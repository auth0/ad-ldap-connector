'use strict';

const { expect } = require('chai');
const proxyquire = require('proxyquire').noCallThru();

describe('lib/ldap initialize()', function () {
  let ldapModule;
  let mockConfig;
  let mockSecureStorage;
  let secureStorageStoreCalls;
  let secureStorageGetCalls;
  let secureStorageGetResult;

  function buildLdapModule() {
    return proxyquire('../lib/ldap', {
      './config': mockConfig,
      './secureStorage': mockSecureStorage,
      // stub modules not under test so the module loads cleanly
      ldapjs: { createClient: function () { return { on: function () {} }; } },
      './exit': function () {},
      cb: function (fn) { return fn; },
      https: { globalAgent: { options: {} } },
      dns: {},
    });
  }

  beforeEach(function () {
    secureStorageStoreCalls = [];
    secureStorageGetCalls = [];
    secureStorageGetResult = 'keychain-password';

    mockConfig = {
      values: {},
      get: function (key) { return this.values[key]; },
      set: function (key, val) { this.values[key] = val; },
      clear: function (key) { delete this.values[key]; },
    };

    mockSecureStorage = {
      keys: {
        LDAP_BIND_PASSWORD: 'ldap-bind-password',
      },
      store: async function (key, value) {
        secureStorageStoreCalls.push({ key, value });
      },
      get: async function (key) {
        secureStorageGetCalls.push({ key });
        return secureStorageGetResult;
      },
    };

    ldapModule = buildLdapModule();
  });

  describe('when neither LDAP_BIND_PASSWORD nor LDAP_BIND_CREDENTIALS is present', function () {
    it('should fetch credentials from secure storage', async function () {
      await ldapModule.initialize();
      expect(secureStorageGetCalls).to.have.length(1);
      expect(secureStorageGetCalls[0].key).to.equal('ldap-bind-password');
    });

    it('should not store anything to secure storage', async function () {
      await ldapModule.initialize();
      expect(secureStorageStoreCalls).to.have.length(0);
    });
  });

  describe('bind credentials used by the connection', function () {
    async function getBinds(values) {
      const binds = [];
      Object.assign(mockConfig.values, { LDAP_URL: 'ldap://localhost', LDAP_BIND_USER: 'cn=admin' }, values);
      const ldap = proxyquire('../lib/ldap', {
        './config': mockConfig,
        './secureStorage': mockSecureStorage,
        ldapjs: {
          createClient: () => ({
            on: () => {},
            search: () => {},
            bind: (user, password, callback) => {
              binds.push([user, password]);
              // complete the initial bind only, so the heartbeat's bind is recorded and then stops
              if (binds.length === 1) callback();
            },
          })
        },
        './exit': () => {},
        cb: (fn) => ({ timeout: () => fn }),
        https: { globalAgent: { options: {} } },
        dns: {},
      });
      await ldap.initialize();
      ldap.client;
      return binds;
    }

    // initial bind followed by the heartbeat's bind
    const adminBinds = [['cn=admin', 'keychain-password'], ['cn=admin', 'keychain-password']];

    it('should use bind credentials when anonymous search is disabled', async function () {
      expect(await getBinds({ ANONYMOUS_SEARCH_ENABLED: false })).to.deep.equal(adminBinds);
    });

    it('should bind anonymously when anonymous search is enabled', async function () {
      expect(await getBinds({ ANONYMOUS_SEARCH_ENABLED: true })).to.deep.equal([['', '']]);
    });

    it('should use bind credentials over anonymous search when LDAP_PREFER_BIND_CREDENTIALS is set', async function () {
      const binds = await getBinds({ ANONYMOUS_SEARCH_ENABLED: true, LDAP_PREFER_BIND_CREDENTIALS: true });
      expect(binds).to.deep.equal(adminBinds);
    });
  });
});
