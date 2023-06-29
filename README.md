# Auth0 AD/LDAP Connector

The __AD/LDAP Connector (1)__, is a bridge between your __Active Directory (2)__  and the __Auth0 Service (3)__. It runs on Windows, Mac and Linux. This bridge is necessary because AD is typically locked down to your internal network, and Auth0 is as cloud service running on a completely different context.

![](https://images.ctfassets.net/cdy7uua7fh8z/1xMpdHrtor0TR7F1gZ96zL/130e13f59b728fe14e00f1815b90103f/ldap-connect.png)

You can install multiple instances of the connector for high availability and load balancing. Also, all connections are out-bound: from the connector to the Auth0 Server, so in general no changes to the firewall need to be applied.

Configuring an AD/LDAP connection in Auth0 requires two simple steps:

### 1. Creating an AD/LDAP Connection in Auth0

The first step is creating a new Connection on the dashboard:

__Connections > Enterprise > AD/LDAP__

![](https://cdn.auth0.com/docs/media/articles/connections/enterprise/active-directory/ldap-create.png)

Name the connection and check whether you want `Kerberos` enabled for this connection. If you enable this, you need to enter the range of IP addresses from where `Kerberos` authentication will be enabled. These would typically be the intranet where `Kerberos` would work.

![](https://cdn.auth0.com/docs/media/articles/connections/enterprise/active-directory/ldap-create-2.png)

__Save__ the configuration. You are done on the Auth0 side! You will then be prompted to download the __AD/LDAP Connector__ on your machine.

![](https://cdn.auth0.com/docs/media/articles/connections/enterprise/active-directory/ldap-create-3.png)

> We ship different versions of the Connector to install it on multiple platforms: Windows, Linux and OS X

Keep the __TICKET URL__ at hand as you will need it later.

### 2. Installing the AD/LDAP Connector

#### Auth0 AD LDAP Connector Setup (Windows Agent)
On Windows, the Connector is packaged as a standard installer file (__MSI__). Run it on the machine you want to install it and follow the installation wizard:

![](https://cdn.auth0.com/docs/media/articles/connector/install/adldap-connector-setup.png)

> The __AD/LDAP Connector__ in Windows is installed as a Service:

![](https://cdn.auth0.com/docs/media/articles/connector/install/adldap-connector-services.png)

Once the installation is complete, you will see the following screen on a browser (notice that the browser is opening a page on the local machine).

Enter the __TICKET URL__ that was generated in __Step 1__.

The __Ticket URL__ uniquely identifies this connector in Auth0. Don't share it with anyone. The Connector will use this to communicate with Auth0 Server and automatically complete the configuration.

![]()

If successful, the next screen will allow you to enter your __Active Directory__ connection parameters. Namely:

* The __LDAP Connection String__ (this is the network location of the server)
* The __Base DN__
* A __Username__ and a __Password__

These are credentials used by the __AD/LDAP Connector__ to authenticate itself with AD.

![](https://s3.amazonaws.com/blog.auth0.com/adldap_04.PNG)


### 3. Testing your new Active Directory/LDAP connection

Go back to your Auth0 Dashboard and you should see a green dot next to your Connection definition:

![](https://s3.amazonaws.com/blog.auth0.com/adldap_07.png)

This signals that the __AD/LDAP Connector__ is online and working. Click in __Try__ to test the entire flow. If you configured `Kerberos` and testing this inside your network, your login will happen automatically.

If you didn't configure `Kerberos` or you are outside your intranet you will be prompted for credentials. After successful authentication you should see the test screen showing the user profile:

![](https://s3.amazonaws.com/blog.auth0.com/adldap_08.png)

> Notice the __User profile__ includes the __Groups__ a user belongs to in AD. This will include any nested groups (flattened list).

### 4. High availability

High availability is achieved through multiple instances of the connector running simultaneously.

1.  Install the connector on the first machine and follow all the steps. Once you have the connection running with only one agent move to the next step.
2.  In the AD LDAP configuratino page click on __Import / Export__ and then click __Export__. Keep a copy of the zip file.
3.  Install the connector on the second machine, when the browser opens and requests entering the __Ticket URL__, click on __Import / Export__.
4.  In the __Import__ section select the file you downloaded from the first machine and click __Upload__.
5.  Repeat from step 3 to 4 for every node you want to configure.

## Running behind a proxy

We discourage running the connector behind an http proxy.

If you still want to try it out behind a proxy you need an environment variable `http_proxy` or `HTTP_PROXY` set to `http://my-proxy:8080`.

## Troubleshooting

If you always get invalid username or password, try to search a profile by password with the following command:

```
node -e "require('./lib/config'); var Users = require('./lib/users'); var users = new Users(); users._queue.push(function(){users.getByUserName('the-username-you-are-trying', function (err, user) { console.log(user); } ); });"
```

By default the connector search using this query LDAP `(sAMAccountName={0})`, you can override this in the config.json file:

```
	"LDAP_USER_BY_NAME": "(cn={0})",
```

If you get "Invalid Ticket" when configuring the connector for the first time, the most likely cause is a network issue (e.g. connector behind a proxy). Try connecting to `https://{your tenant}.auth0.com/testall` with a browser other than IE.

Under FreeIPA, it is necessary to prefer the use of the LDAP bind user and password over anonymous search even when anonymous search is enabled on the FreeIPA server, otherwise, email authentication will not work. You can set the connector to prefer using the bind credentials in the config.json file:

```
    "LDAP_PREFER_BIND_CREDENTIALS": true,
```

Then re-run the installer (or `node setup/index.js` on Linux), which will ask for the bind user and password if they are not already set. The password is kept in secure storage, not in config.json.

## Local development with the mock LDAP server

`mock-ldap/mock-ldap-server.js` is a small in-memory LDAP server (built on `ldapjs`) that serves the
sample directory in `mock-ldap/mock_ldap_data.json`. It lets you exercise the connector without a
real Active Directory. It listens on port `4444` with base DN `dc=example,dc=org` and bind user
`cn=admin,dc=example,dc=org` / password `admin`.

### Plain LDAP

```
node mock-ldap/mock-ldap-server.js
```

This serves plain `ldap://0.0.0.0:4444`. Point the connector at it by setting `LDAP_URL` to
`ldap://localhost:4444` in `data/config.json`.

### SSL (LDAPS) mode

Pass both `--cert` and `--key` to serve `ldaps://localhost:4444` instead. If either flag is missing,
the server falls back to plain LDAP.

```
node mock-ldap/mock-ldap-server.js --cert /path/to/server.crt --key /path/to/server.key
```

No certificates are committed to the repo — you supply your own. The certificate's SAN must include
`localhost`, since LDAPS mode binds to that host. A quick way to generate a throwaway chain
(root → intermediate → leaf, with the server presenting leaf + intermediate):

```
mkdir -p /tmp/ldaps/ca && cd /tmp/ldaps
openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.crt -days 365 \
  -subj "/CN=Test Root" -addext "basicConstraints=critical,CA:TRUE"
openssl req -newkey rsa:2048 -nodes -keyout int.key -out int.csr -subj "/CN=Test Intermediate"
openssl x509 -req -in int.csr -CA root.crt -CAkey root.key -CAcreateserial -out int.crt -days 365 \
  -extfile <(echo "basicConstraints=critical,CA:TRUE")
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost"
openssl x509 -req -in server.csr -CA int.crt -CAkey int.key -CAcreateserial -out leaf.crt -days 365 \
  -copy_extensions copyall
cat leaf.crt int.crt > server.crt
cp root.crt ca/root.crt
```

Then start the server with `--cert /tmp/ldaps/server.crt --key /tmp/ldaps/server.key` and configure
the connector:

```
	"LDAP_URL": "ldaps://localhost:4444",
	"LDAP_BASE": "dc=example,dc=org",
	"LDAP_BIND_USER": "cn=admin,dc=example,dc=org",
	"SSL_CA_PATH": "/tmp/ldaps/ca"
```

`SSL_CA_PATH` points at a *directory* of CA files (matched by the `SSL_CA_FILE` pattern, default
`.+\.(pem|crt|cer)$`), so the connector trusts the private root that signed the LDAPS certificate.

> **Note:** when `SSL_CA_PATH` is set, Node uses that CA list as the complete trust store and no
> longer trusts its built-in public roots. The connector also opens a WSS connection to the Auth0
> hub, which is served by a public CA. On Windows and Linux the system cert store (imported
> automatically) already includes the public roots, so both connections work. For local testing with
> a dedicated CA directory, add Node's built-in roots alongside your private root so public TLS keeps
> working:
>
> ```
> node -e 'const tls=require("tls"),fs=require("fs");fs.writeFileSync("/tmp/ldaps/ca/node-roots.pem", tls.rootCertificates.join("\n")+"\n")'
> ```

## Issue Reporting

If you have found a bug or if you have a feature request, please report them 
by [Opening an issue] (https://auth0.com/docs/troubleshoot/customer-support/open-and-manage-support-tickets).

Please do not report security vulnerabilities on the public GitHub issue tracker. The [Responsible Disclosure Program](https://auth0.com/whitehat) details the procedure for disclosing security issues.

## Author

[Auth0](auth0.com)

## License

This project is licensed under the MIT license. See the [LICENSE](LICENSE) file for more info.
