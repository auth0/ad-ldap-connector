'use strict';

const { expect } = require('chai');
const proxyquire = require('proxyquire').noCallThru();

describe('lib/ldap operations during a service account bind', function () {
  let sent;
  let pendingBinds;
  let client;

  const settings = {
    LDAP_URL: 'ldap://localhost',
    LDAP_BASE: 'dc=example',
    LDAP_BIND_USER: 'cn=admin',
    LDAP_HEARTBEAT_SEARCH_QUERY: 'heartbeat',
    LDAP_HEARTBEAT_SECONDS: 60,
  };

  beforeEach(function () {
    sent = [];
    pendingBinds = [];
    const ldap = proxyquire('../lib/ldap', {
      './config': { get: (key) => settings[key] },
      './secureStorage': { keys: {}, get: async () => 'password' },
      ldapjs: {
        createClient: () => ({
          on: () => {},
          bind: (user, password, callback) => {
            sent.push(`bind ${user}`);
            pendingBinds.push(callback);
          },
          search: (base, options) => sent.push(`search ${options.filter || options}`),
          modify: (dn) => sent.push(`modify ${dn}`),
        })
      },
      './exit': () => {},
      cb: (fn) => ({ timeout: () => fn }),
      https: { globalAgent: { options: {} } },
      dns: {},
    });
    client = ldap.client;
  });

  it('should hold searches and modifications until the initial and heartbeat binds complete', function () {
    client.search('dc=example', { filter: 'user' }, () => {});
    client.modify('uid=user', [], () => {});
    expect(sent).to.deep.equal(['bind cn=admin']);

    pendingBinds.shift()(); // initial bind completes and the first heartbeat binds again
    expect(sent).to.deep.equal(['bind cn=admin', 'bind cn=admin']);

    pendingBinds.shift()();
    expect(sent.slice(2)).to.deep.equal(['search heartbeat', 'search user', 'modify uid=user']);
  });

  it('should send operations right away when no service account bind is in progress', function () {
    pendingBinds.shift()();
    pendingBinds.shift()();
    sent = [];

    client.search('dc=example', { filter: 'user' }, () => {});
    expect(sent).to.deep.equal(['search user']);
  });

  it('should not hold operations while a user bind is in progress', function () {
    pendingBinds.shift()();
    pendingBinds.shift()();
    sent = [];

    client.bind('uid=user', 'password', () => {});
    client.search('dc=example', { filter: 'user' }, () => {});
    expect(sent).to.deep.equal(['bind uid=user', 'search user']);
  });

  it('should still run held operations when the bind fails', function () {
    client.search('dc=example', { filter: 'user' }, () => {});

    pendingBinds.shift()(new Error('Invalid Credentials'));
    expect(sent).to.deep.equal(['bind cn=admin', 'search user']);
  });
});
