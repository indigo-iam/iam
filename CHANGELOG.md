# Changelog

## 1.16.1 (2026-12-23)

### What's Added

* (Experimental) Add JSON Patch support (RFC 6902) for `client_name` and `client_description` at `PATCH /iam/api/clients/{clientId}`

### What's Changed

* Honor the requested `count` in account and group searches up to 1000 results per page, keeping the default page size of 10
* Restore support for decrypting SAML assertions with legacy OpenSAML 2
* Centralize log sanitization to prevent log injection and reduce exposure of sensitive data in logs
* Replace the `java-totp` dependency with an internal RFC 6238 implementation

## 1.16.0 (2026-12-10)

### What's Added

* Add configurable SAML `ForceAuthn` for the default SSO profile through `IAM_SAML_FORCE_AUTHN`
* Add configurable dashboard routing through `IAM_DASHBOARD_BASE_PATH`
* Allow disabling legacy dashboard and management views through `IAM_DASHBOARD_LEGACY_ENABLED`
* Include an optional Prometheus JMX exporter in the login-service Docker image
* Add POST support to the UserInfo endpoint
* Add configurable account lifecycle lock duration through `IAM_ACCOUNT_LIFECYCLE_LOCK_AT_MOST_FOR`

### What's Changed

* Enable CSRF protection for browser-based IAM flows
* Bind OAuth consent submissions to the authorization request displayed to the user
* Escape HTML-sensitive characters when serializing user information for browser views
* Increase authorization code randomness to 256 bits
* Remove implicit grant and response type support, including legacy client settings through a database migration
* Reject `RSA1_5` for JWE encryption and decryption, and remove it from discovery metadata
* Reject `none` as the default JWS signing algorithm and remove it from advertised ID token signing algorithms
* Reject BCrypt passwords longer than 72 UTF-8 bytes and validate TOTP encryption passwords against the same limit
* Require JWT client assertions to contain the IAM issuer as their single audience
* Return the server's default signing algorithm as `id_token_signed_response_alg` in client registration responses
* Populate default client scopes from non-restricted system scopes
* Preserve requested scope ordering after authorization policy filtering
* Preserve requested administrative scopes for administrators and required dashboard scopes during administrator dashboard login
* Log scopes removed by authorization policies
* Reject requests for administrative or SCIM scopes from public clients instead of silently filtering them
* Reject the `client_credentials` grant for public clients (`token_endpoint_auth_method=none`) during client registration, management updates and token requests
* Remove the `client_credentials` grant from existing public clients through a database migration
* Update the last-used date of active clients during introspection when client usage tracking is enabled
* Omit refresh token values from token management API responses
* Return HTTP `409 Conflict` instead of `400 Bad Request` when creating or updating a duplicate scope policy
* Fix OpenID Connect discovery response serialization when using the Redis cache
* Allow spaces and other whitespace in label and attribute values while still rejecting newlines and carriage returns
* Load all client pages in the legacy dashboard token view and fix token filtering
* Use the configured dashboard path for redirects and select notification links according to the legacy dashboard setting
* Configure dashboard OAuth redirect URIs from the dashboard base path and include `/dev` and `/devcontainer` callbacks only with the `dev` profile; avoid rewriting unchanged client secrets
* Fix account-linking error responses
* Prevent duplicate AUP reminder emails by serializing scheduled reminder tasks
* Make authorization code creation and device code approval transactional to prevent orphaned authentication holders and garbage-collection races
* Coordinate CERN HR synchronization and expired-account processing under a shared lifecycle lock
* Restore eligible CERN accounts during HR synchronization and exclude accounts with synchronization failures from subsequent expiration processing
* Run the login-service Docker image as the non-root `iam` user (UID/GID 10001)
* Extract Flyway database migrations into the `iam-db-migrations` module
* Upgrade Spring Boot to 2.7.18, Spring Framework to 5.3.39 and Spring Security to 5.8.16
* Upgrade Flyway to 8.5.13, H2 to 2.1.214 and EclipseLink to 2.7.16
* Upgrade Nimbus JOSE JWT to 10.0.2, Jackson to 2.18.11, Guava to 33.7.1-jre and VOMS API Java to 3.4.1
* Add Java 21 to the build matrix; Docker images continue to use Java 17
* Update test dependencies and memory settings, extend regression coverage and exclude JavaScript assets from Java coverage reports
* Prevent client_id changes on update 
* Restrict self-service email and profile picture edits by default for non-admins users
* Consider also the participation start date on CERN HR membership validation
* Restrict ROLE_GM access to several API endpoints

### Notes

* Password grant has been officially deprecated. Future releases will remove it, following latest OAuth2.1 RFC.
* Clients using the implicit flow must migrate to the authorization code flow. Existing implicit grant and response type settings are removed by the database migration.
* JWT client assertions must use the IAM issuer identifier as the only `aud` value. Assertions using the token endpoint URL or multiple audiences are rejected.
* Browser integrations must supply a valid CSRF token for protected state-changing requests.
* Public clients cannot use `client_credentials` even if previously configured. Database migration V128 removes this grant from existing public clients; affected integrations must use an appropriate grant or a confidential client with authentication.
* Token management API consumers must no longer expect the refresh token `value` field in responses.
* Clients of the scope policy API should handle HTTP `409 Conflict` for duplicate policies instead of `400 Bad Request`.
* Passwords longer than 72 UTF-8 bytes are no longer accepted. If an existing TOTP encryption password exceeds this limit, rotate it using the previous IAM version before upgrading; do not truncate the existing encryption password.
* Review mounted-file and directory permissions for the login-service Docker image: the service now runs with UID/GID 10001. The bundled JMX exporter is disabled by default and can be enabled through `IAM_JAVA_OPTS` as described in `iam-login-service/docker/README.md`.
* The legacy dashboard remains enabled by default. Set `IAM_DASHBOARD_LEGACY_ENABLED=false` to disable its views and configure `IAM_DASHBOARD_BASE_PATH` for the replacement dashboard.
* The account lifecycle lock defaults to `PT2H`. Set `IAM_ACCOUNT_LIFECYCLE_LOCK_AT_MOST_FOR` to a duration longer than the maximum expected job runtime.

### Security advisories

The [EGI Software Vulnerability Group advisory](https://advisories.egi.eu/Advisory-EGI-SVG-2026-60) summarizes the vulnerabilities fixed in this release. Details are available in the individual GitHub advisories:

- [GHSA-5vxx-8h8v-28m7](https://github.com/indigo-iam/iam/security/advisories/GHSA-5vxx-8h8v-28m7)
- [GHSA-66hm-wwm6-f8q6](https://github.com/indigo-iam/iam/security/advisories/GHSA-66hm-wwm6-f8q6)
- [GHSA-2g35-3m98-j5jr](https://github.com/indigo-iam/iam/security/advisories/GHSA-2g35-3m98-j5jr)
- [GHSA-56hg-v8cf-3rm6](https://github.com/indigo-iam/iam/security/advisories/GHSA-56hg-v8cf-3rm6)
- [GHSA-fpc2-gcf3-7mrh](https://github.com/indigo-iam/iam/security/advisories/GHSA-fpc2-gcf3-7mrh)
- [GHSA-m77q-xhxp-gpw5](https://github.com/indigo-iam/iam/security/advisories/GHSA-m77q-xhxp-gpw5)
- [GHSA-m7rx-vv4g-4jq2](https://github.com/indigo-iam/iam/security/advisories/GHSA-m7rx-vv4g-4jq2)

## 1.15.1 (2026-11-24)

* Rebuild container images with an updated Eclipse Temurin 17 runtime addressing the Java4Shell vulnerability (CVE-2026-114938)

## 1.15.0 (2026-10-26)

### What's Added

* Implement Explicit Client Registration when acting as an OpenID Federated Relying Party
* Add SCIM AARC "User" and "Group" schema 
* Add SCIM 2.0 discovery endpoints and iprove SCIM protocol compliance
* Add support for certificate-bound access tokens 
* Persist access-token claims instead of complete JWT values
* Hash client secrets and add benchmark for encoder 
* Publish stable Docker tag for latest release builds 
* Make external_authn inclusion configurable and remove it from UserInfo
* Add configurable lockout for local password and IAM TOTP authentication
* Add flyway-repair profile to VOMS-AA
* Add OPA-backed scope authorization with client-aware policies 
* Add OIDC post-logout redirect URI support

### What's Changed

* Remove iam-test-client module
* Fix URL-encoding/decoding of client credentials in Authorization header when client id is a URI
* Align user interface min-length for name/surname/username with backend (min 2)
* Remove CNAF Maven mirror and add Shibboleth repository
* Fix admin-only custom scopes configuration
* Enable AUDIT level in VOMS Attribute Authority
* Bump voms-api-java version from 3.3.8 to 3.4.0
* Apply code challenge validation only to the authz code flow
* Fix premature cleanup of device-code authentication holders
* Resume original authorization request after MFA enrollment during JiT user provisioning
* Return WLCG groups only when explicitly requested
* Preserve requested WLCG scope ordering in issued tokens
* Prevent the use of client_secret_jwt authentication method

## 1.14.5 (2026-11-24)

* Rebuild container images with an updated Eclipse Temurin 17 runtime addressing the Java4Shell vulnerability (CVE-2026-114938)

## 1.14.4 (2026-09-18)

### What's Changed

* Correct grant type comparison in refresh token validation

## 1.14.3 (2026-09-14)

### What's Changed

* Fix the available values displayed in client cryptographic settings
* Remove remaining MITREid dependencies from the login-service and persistence modules
* Update refresh token persistence to use `ExpiringOAuth2RefreshToken`
* Preserve external authentication information after MFA
* Preserve the complete JSON UserInfo response when processing claims
* Fix external OIDC provider client configuration properties
* Include the `schac_home_organization` claim in access tokens
* Add UserInfo audit events and improve logging during external OIDC authentication

## 1.14.2 (2026-07-24)

### What's Changed

* Fix broken client owners API calls
* Handle count zero for group member API calls properly
* Fix AARC claims
    * Fix voperson_external_affiliation according to AARC-G056
    * Fill in the eduPersonAssurance attribute with the value from the remote IdP, if available
    * Add support for schac_home_organization according to AARC-GO56
* Fix voperson_id and eduPersonScopedAffiliation generation logic
    * Use `aarc-profile.affiliation-scope` instead of `iam_organisation_name` as the scope. Issuer is the fallback value.
* Enforce Dashboard required behaviours when enabled
    * Include scopes in access tokens
    * Include authorities in ScimUser object
* Fix wrong numbers logged by garbage collector
* Enhance AUDIT events: RegistrationTokenIssuedEvent, ResourceTokenIssuedEvent and IdTokenIssuedEvent
* Clean up expired registrations and associated accounts
* Add grantType parameter for token events
* Enforce client-specific PKCE configuration and improve PKCE handling
* Enhance IAM-native ApprovedSite service and improve consent management API
* Add iam-voms-aa RPM (and refactor RPM build)
* Import OIDCAuth* from MitreID and related deps
    * Fix broken support PKCE when authenticathing through a remote OIDC provider
* Validate group name uniqueness before group creation
* Make the SAML WAYF login button configurable
* Enhance user experience after client creation and secret rotation

## 1.14.1 (2026-06-10)

### What's Changed

* Allow access to / without authentication and redirect to login
* Add/unset client secret when updating client authn method
* Fix API error by importing Scope API, Service, Controller and Repository from Mitre
* Remove web-finger discovery endpoint
* Search for the SAML attribute by alias during registration/login
* Enforce client AuthN method validation at token endpoint
* Minor fix on AarcClaimValueHelper affiliation retrieval
* Add explicit modifying annotation to avoid entity manager errors

## 1.14.0 (2026-05-04)

### What's Changed

* Added support for AARC-G061 IDP hinting guideline
* Added a paginated Group Requests API
* Added support for signed RPMs
* Aligned authorization between the SCIM `/me` endpoint and the corresponding `Users/{id}` endpoint
* Ensured the client secret is returned only upon client creation and secret rotation
* Prevented multiple AUP reminder emails from being sent
* Added support for X.509 linking during registration
* Fix unhandled errors in the IAM account clients endpoint
* Added a client option to disable upscoping during token exchange
* Added a Dockerfile for VOMS-AA and renamed the final image to `indigoiam/iam-voms-aa`
* Stopped redirecting pre-authenticated users to the AUP page
* Added a filter to enforce MFA for all users
* Added a list of claims based on the requested scopes when introspecting AARC tokens
* Fixed a TLS issue when downloading SAML metadata files
* Fixed a duplicate key error for case-insensitive `info_key`
* Added support for AARC-G052 Proxied Token Introspection implementation
* Added support for OpenID Federation automatic client registration
* Added support for a TOTP encryption key rotation mechanism during bootstrap
* Added an option which allows to not store access tokens in the database
* Follow RFC-4086 when creating the authorization code value
* New dashboard client credentials configurable on bootstrap
* Added storage.poll matcher in wlcg-scopes profile
* Upgraded voms-api-java from 3.3.6 to 3.3.8 in order to upgrade to Bouncy Castle v1.84
* Added alternative API endpoint for getting the approved site list with client details
* Added SAML authn-context class-refs configurable list
* Refactored VOMS-AA yaml configuration files
* Enhanced/optimized IAM login service yaml profiles
* Added support for AUDIT log in VOMS-AA service
* Always prompt users to authorize scopes on device flow
* Changed default remember decision to none during authorization code flow
* Removed test keystore from the generated RPM
* Support for XSString as SAML attribute value type

### Notes for VOMS-AA

* Docker image name has changed from `indigoiam/voms-aa-bp` to `indigoiam/iam-voms-aa`
* The service no longer logs issued proxies at INFO logging level
* New AUDIT events have been added: VomsProxyIssuedEvent, VomsProxyDeniedEvent

### Notes for INDIGO IAM

* The error returned on asking for a Token Exchange with an expired or malformed subject token has been changed from `invalid_token` to `invalid_grant`, according to the [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html). The response HTTP status code changed also from 401 to a proper 400.

## 1.13.5 (2026-06-15)

### What's Changed

* Sanitize registration key in error page
* Sanitize PasswordReplacedEvent log message
* Strengthen redirect URI validation

## 1.13.4 (2025-01-26)

### What's Changed

* Fix SCIM filtering query parameter name
* Fix invalid lower case introspection token_type_hint parameter
* Fix missing validation check for token
* Fix multiple AUP reminder emails sent
* Fix read-only registration fields

## 1.13.3 (2025-12-09)

### What's Changed

* Don't fallback on default JWT profile when the requested scopes clarifies the desired one
* Evaluate all SAML identifiers resolved on login to avoid errors after a change in strategy
* Fix issue about missing pre-filled registration values
* Convert the SCIM X.509 DTO before sending email to avoid wrong notification and an error on uploading PEM certificates

## 1.13.2 (2025-11-25)

### What's Changed

* Restore local login link for hidden case
* Fix group membership requests acceptance and refusal propagation properly
* Fix registration's form fields configuration by making it case insensitive
* Make it clear for admins how strong is the client reset operation

## 1.13.1 (2025-11-20)

### What's Changed

* Fix expired client query to avoid suspension of all clients when using openid-federation profile
* Fix duplicated sub claim in UserInfo response
* Restore scope claim in UserInfo response
* Ignore empty strings when computing claim values
* Fix epoch timestamps unit from milliseconds to seconds for both Introspection and UserInfo responses

## 1.13.0 (2025-11-03)

### What's Changed

* Search users by Subject DN
* Store user affiliation into user info table
* Return only FQANs with parent group equal to the VO name in the proxy
* Add endpoint to retrieve clients owned by user
* Option to limit custom scopes to admins only
* Allow users to remove themselves from groups
* SCIM API bulk operations
* Configurable support button
* Implement SCIM filtering
* Enable command line execution for development
* Configurable text in the registration button
* Configurable 'nbf' duration for tokens
* Restrict authZ on /iam/account/search endpoint
* Add RPM build workflow on Continuous Integration
* Ensure removal of configured MFA totp before account deletion
* Add endpoint to retrieve the list of group memberships of a user
* Synch affiliation with CERN HR DB
* Notify VO Admins when a certificate is added
* Revoke all refresh tokens for a client
* Implement JIT account provisioning for OPs
* Fix both H2 and MySQL devcontainers by
* Scoped voPerson_id
* Build and expose the OpenID Provider's OID Federation Entity Configuration
* Implement OID Federation Trust Chain resolution and validation
* Implement OID Federation Explicit Client Registration
* Add openid_relying_party metadata
* Token lifetime configurable in token request
* Fix wrong information displayed when viewing other accounts with READER_ROLE
* Update nimbus-jose-jwt dependency version to 9.37.4

## 1.12.3 (2025-10-08)

### What's Fixed

* Fix for [Advisory-EGI-SVG-2025-18](https://advisories.egi.eu/Advisory-EGI-SVG-2025-18)
* Fix for [Advisory-EGI-SVG-2025-19](https://advisories.egi.eu/Advisory-EGI-SVG-2025-19)

## 1.12.2 (2025-08-05)

### What's Changed

* Upgrade CANL to 2.8.3 and Bouncy Castle to 1.81 by moving to latest VOMS API Java v3.3.6

### Note

This update fixes a problem we observed with VOMS API Java v3.3.5,
firstly added to the release candidates of IAM v1.12.0 and later downgraded to v3.3.4 before
the official release.

## 1.12.1 (2025-08-04)

### What's Fixed

* Fix link/unlink x509 personal certificate issue due to runtime bouncy-castle conflict
* Consider both subject DN and issuer DN when unlinking x509 personal certificate
* Send acr_values only when mfa is included within the active profiles
* Ensure access tokens are not issued before totp verification
* Add validation when registration fields are read-only

### Note

The Multi-Factor Authentication feature is still considered as experimental.
It will be enhanced and expanded in future releases, based also on users feedback.

## 1.12.0 (2025-05-29)

### What's Changed

* Integrate MFA with external OIDC and SAML providers by @rmiccoli in #918
* Log the outcome of a VOMS proxy request by @enricovianello in #921
* Upgrade dependencies and minor cleanups by @enricovianello in #966
* Add PATCH replace operation to SCIM Group endpoint by @mmutadich in #955
* Support no mandatory notes on registration by @Sae126V in #948
* Allow users to see group's labels from dashboard by @rmiccoli in #944
* Support DER & URL-Encoded PEM client certificates by @balciiberk in #938
* Add support for `voperson_id` claim in the AARC JWT profile by @S203932 in #958 
* Add support for resource parameter by @federicaagostini in #916 
* Show the number of active users by @rmiccoli in #943
* Add endpoint to search users by their authority by @federicaagostini in #940 
* Allow to customize the email subject prefix by @federicaagostini in #941 
* Integrate MFA with x.509 authentication by @garaimanoj in #926 
* Assign oidc-agent clients ownership to the whom approved it by @federicaagostini in #917
* AUP exemption for service accounts by @garaimanoj in #811 
* Add a READER role that gives read access to users and groups info by @garaimanoj in #842 
* Support JDBC session on same db by @DonaldChung-HK in #898 

### What's Fixed

* Fix scope policy filter when refresh token has been already issued by @enricovianello
* Fix blank user's detail view for group managers by @rmiccoli in #967
* Fix Device Code Flow null pointer error by @enricovianello
* Avoid persisting too long request parameters by @garaimanoj in #957
* Change the message when identifying with X509 and the account is suspended by @rmiccoli in #965
* Fix missing delete label event by @enricovianello in #950 

### MFA experimental feature summary (updated)

* Each authenticated user can enable/disable MFA through a button in their homepage
  * user will use an authenticator, as it is required to generate the time-based one-time passwords (TOTPs) necessary for authentication
* If issues arise with the authenticator, the IAM administrator can disable MFA for a user
* Authenticator working with all the supported authentication mechanisms: local credentials, X.509 certificates and external providers
* Encryption and decryption of MFA secrets

## 1.11.2 (2025-05-28)

### What's Fixed

* Fix scope policy filter when refresh token has been already issued by @enricovianello in https://github.com/indigo-iam/iam/pull/982

## 1.11.1 (2025-05-12)

### What's Fixed

* Fix early approved device code by @enricovianello in https://github.com/indigo-iam/iam/pull/977

## 1.11.0 (2024-12-19)

### What's Changed

* Add confirmation before rotate client secret by @SteDev2 in https://github.com/indigo-iam/iam/pull/875
* Fix account mapping in VOMS AA by @rmiccoli in https://github.com/indigo-iam/iam/pull/872
* Add POST endpoint for registration requests confirmation by @enricovianello in https://github.com/indigo-iam/iam/pull/881
* Fix CERN lifecycle handler by @enricovianello in https://github.com/indigo-iam/iam/pull/871, https://github.com/indigo-iam/iam/pull/896
* Grant admin scopes to admin-approved clients only by @rmiccoli in https://github.com/indigo-iam/iam/commit/6bbaccd4e85cc1dc1659ea10fa31dd5307b2dc62
* Client-credentials flow won't create a refresh token by @rmiccoli in https://github.com/indigo-iam/OpenID-Connect-Java-Spring-Server/pull/22
* Redirect to login page when signing AUP by @federicaagostini in https://github.com/indigo-iam/iam/commit/5acde91cd333d139991e2ba1ee6d5fe062d986a0
* Fix missing update of matchingPolicy by @garaimanoj in https://github.com/indigo-iam/iam/commit/f15ef57b1e11f3f08e1b5cb2462520efd3c1108d
* Find account by certificate sub and iss in VOMS AA by @rmiccoli in https://github.com/indigo-iam/iam/pull/897
* Exclude IAM optional groups from VOMS AC by @rmiccoli in https://github.com/indigo-iam/iam/pull/894
* Find account by certificate sub and iss in VOMS AA by @rmiccoli in https://github.com/indigo-iam/iam/pull/897
* Prevent the issue of broken SAML login flow by @DonaldChung-HK in https://github.com/indigo-iam/iam/pull/885

### Added

* (_Experimental_*) Implement MFA by @sam-glendenning, @rmiccoli, @garaimanoj, @Sae126V in https://github.com/indigo-iam/iam/pull/733

(*) This initial release featuring Multi-Factor Authentication is experimental and will be enhanced and expanded with new features in future releases, based also on user feedback.

### MFA experimental feature summary

* Each authenticated user can enable/disable MFA through a button in their homepage
  * user will use an authenticator, as it is required to generate the time-based one-time passwords (TOTPs) necessary for authentication
* If issues arise with the authenticator, the IAM administrator can disable MFA for a user
* Authenticator working for local authentication only
  * integration with X.509 certificates and external providers not yet supported
* Encryption and decryption of MFA secrets

#### Configuration

The `mfa` Spring profile is used to enable MFA functionality. By default, MFA is disabled for all users.

## 1.10.2 (2024-09-30)

### What's Changed

* Add devcontainer configuration https://github.com/indigo-iam/iam/pull/835
* Track refresh tokens in access token AUDIT logs https://github.com/indigo-iam/iam/pull/838
* Combine CERN HR logic with internal life-cycle https://github.com/indigo-iam/iam/pull/844

## 1.10.1 (2024-08-22)

### What's Fixed

* Fix repeated suspensions https://github.com/indigo-iam/iam/pull/831
* Fix typo in AUDIT log for suspended accounts https://github.com/indigo-iam/iam/pull/832
* Upgrade AngularJS version https://github.com/indigo-iam/iam/pull/820
* Fix AUP signature validity https://github.com/indigo-iam/iam/pull/834

## 1.10.0 (2024-08-05)

### What's Changed

* Send an email when client status changes https://github.com/indigo-iam/iam/pull/802
* Add a statistical anonymous endpoint https://github.com/indigo-iam/iam/pull/790
* PATCH to change AUP signature time works also for client credentials https://github.com/indigo-iam/iam/pull/804
* Add AUP and user's lifecycle missing email notifications https://github.com/indigo-iam/iam/pull/787
* Add groups enrollment logic to be applied after users registration https://github.com/indigo-iam/iam/pull/793
* Add the organization name in all email notifications subjects https://github.com/indigo-iam/iam/pull/810
* Improve password quality check https://github.com/indigo-iam/iam/pull/719
* Allow to totally disable cache https://github.com/indigo-iam/iam/pull/778

### Bug Fixes

* Refresh token flow not allowed for suspended clients https://github.com/indigo-iam/iam/pull/814
* Update angular-jwt script link https://github.com/indigo-iam/iam/pull/822
* Fix error 500 on old mitreId user interface https://github.com/indigo-iam/iam/pull/808

### Configuration Fixes

* Prefix all necessary env variables with IAM_ https://github.com/indigo-iam/iam/pull/807
    * As described into #807, the environment variables `DEFAULT_ACCESS_TOKEN_VALIDITY_SECONDS`, `DEFAULT_DEVICE_CODE_VALIDITY_SECONDS`, `DEFAULT_ID_TOKEN_VALIDITY_SECONDS` and `DEFAULT_REFRESH_TOKEN_VALIDITY_SECONDS` have been renamed with `IAM_` prefix.
* Fix client track-last-used setting location in .yaml https://github.com/indigo-iam/iam/pull/795
    * The client's "last-used" tracking has been disabled by default. You can turn it on by setting `IAM_CLIENT_TRACK_LAST_USED` as true. This feature allows administrators to see how many days have last since last token was issued for each client.
* The `redis-cache.enabled` property has been moved to `cache.redis.enabled`. This property is set by the same environment variable `IAM_REDIS_CACHE_ENABLED` so configurations that relies on this variable are not affected.

### Documentation Fixes

* VOMS-AA replica deployment example provided https://github.com/indigo-iam/iam/pull/729

## 1.9.0 (2024-06-06)

### What's Changed

* Show unrestricted scopes into well-known endpoint https://github.com/indigo-iam/iam/pull/628
* Fix account lifecycle workflow https://github.com/indigo-iam/iam/pull/746
* Administrators can disable a client https://github.com/indigo-iam/iam/pull/747
* Change VOMS warning message when requesting a too long proxy https://github.com/indigo-iam/iam/pull/756
* VO members can re-sign the AUP at any time https://github.com/indigo-iam/iam/pull/757
* Add delete signature and sign on behalf https://github.com/indigo-iam/iam/pull/777
* Increase SAML response skew from 60 to 300 secs https://github.com/indigo-iam/iam/pull/780
* Multiplatform docker https://github.com/indigo-iam/iam/pull/761
* (_Experimental_\*) Fix audit log for issued access tokens and add refresh token event https://github.com/indigo-iam/iam/pull/774
* Fix authorization on SCIM me endpoint https://github.com/indigo-iam/iam/pull/764
* (_Experimental_\*) Add attributes and managed groups to the SCIM user https://github.com/indigo-iam/iam/pull/764
* (_Experimental_\*) Add authorities list to SCIM user https://github.com/indigo-iam/iam/pull/788
* Add last used property to clients https://github.com/indigo-iam/iam/pull/675
* Display how much time is left to AUP expiry https://github.com/indigo-iam/iam/pull/783
* Allow to add nickname as attribute during a registration request https://github.com/indigo-iam/iam/pull/789

\* The introduced AUDIT messages and info to the SCIM user must be considered as experimental and they may be changed in next RC/releases in a backward incompatible way

### Notes

SCIM users response can now be extended in order to list also:
- user's attributes
- user's authorities
- user's managed groups

In order to include authorities and|or managed groups into SCIM users details you need to enable them through the following properties:

```
scim:
  include_authorities: true
  include_managed_groups: true
```
or through the environment variables:

```
IAM_SCIM_INCLUDE_AUTHORITIES=true
IAM_SCIM_INCLUDE_MANAGED_GROUPS=true
```

Attributes can be included into SCIM user response in the same way the labels are:

```
scim.include_attributes[0].name=attribute-name
scim.include_attributes[1].name=another-attribute-name
```

## 1.8.4 (2024-03-25)

### Added
* Add property to show SQL queries (default to false) https://github.com/indigo-iam/iam/pull/702
* Add refresh token value index on database https://github.com/indigo-iam/iam/pull/722
* Add support for admin to customize login layout https://github.com/indigo-iam/iam/pull/668

### Fixed
* Encode/decode token value hash with Charset UTF-8 to match the MySQL algorithm https://github.com/indigo-iam/iam/pull/694
* Update the email address/username without needs to refresh the web UI https://github.com/indigo-iam/iam/pull/686
* Allow Chinese characters to be shown on user's info column https://github.com/indigo-iam/iam/pull/701
* Update login form display strategy https://github.com/indigo-iam/iam/pull/669

### Changed
* Only registered users can get client credentials grant type https://github.com/indigo-iam/iam/pull/683
* Remove possibility to add a client logo URI https://github.com/indigo-iam/iam/pull/697
* Disable client editing through MitreID endpoint (`/api/clients/*`) https://github.com/indigo-iam/iam/pull/703
* Request for an optional "Apply for an account with eduGAIN" button https://github.com/indigo-iam/iam/pull/665

## 1.8.3 (2023-10-30)

### Recommendations
It is **strongly** recommended to **make a backup of your database** before upgrading to v1.8.3 because several migrations are planned. Also, remember that for updates from versions prior to v1.7.2 you **must** first upgrade to v1.7.2.
The migration to v1.8.3 will take an amount of time which will be proportional to the amount of currently active access tokens. This means that if you are deploying IAM with some kind of liveness and readiness probes, it's probably better to **switch them off** before upgrading. This migration may take a long **time.**

### Changed
* Save access token value as an hash in order to use lighter db indexes and avoid conflicts by @rmiccoli in https://github.com/indigo-iam/iam/pull/613
* Avoid upper case characters into VO names by @SteDev2 in https://github.com/indigo-iam/iam/pull/616
* Enable Redis scope matchers and well-known endpoint caching by @federicaagostini in https://github.com/indigo-iam/iam/pull/633
* Consider scope matcher based on string equality for custom scopes by @rmiccoli in https://github.com/indigo-iam/iam/pull/642

### Added
* Add SCIM endpoint entry to well-known endpoint by @federicaagostini in https://github.com/indigo-iam/iam/pull/631
* Update account AUP signature time via API by @rmiccoli in https://github.com/indigo-iam/iam/pull/608
* Add new JWT profile that rename 'groups' claim with 'roles' by @enricovianello in https://github.com/indigo-iam/iam/pull/637
* Add support for displaying specific language name in federation Metadata by @Sae126V in https://github.com/indigo-iam/iam/pull/640
* Add missing "Reuse refresh token" box within client management page  by @rmiccoli in https://github.com/indigo-iam/iam/pull/650
* Add missing foreign keys to the database by @enricovianello, @rmiccoli in https://github.com/indigo-iam/iam/pull/632, https://github.com/indigo-iam/iam/pull/659
* Add OpenID Connect standard claims in ATs for WLCG JWT profile by @rmiccoli in https://github.com/indigo-iam/iam/pull/651

### Fixed
* Allow to add certificates with the same subject DN by @rmiccoli in https://github.com/indigo-iam/iam/pull/624
* Delete unsupported response types by @rmiccoli in https://github.com/indigo-iam/iam/pull/610
* Fix management of tokens lifetime following RFC9068 by @federicaagostini in https://github.com/indigo-iam/iam/pull/620
* Fix CERN Restore workflow by @hannahshort in https://github.com/indigo-iam/iam/pull/645
* Fix authz code flow with PKCE for IAM test client application by @rmiccoli in https://github.com/indigo-iam/iam/pull/653
* Fix authorization on IAM APIs such to avoid cases where access is granted to already approved scopes instead of effective token scopes by @enricovianello in https://github.com/indigo-iam/iam/pull/664

## 1.8.2p2 (2023-09-21)

This release fixes a privilege escalation present in all previous IAM releases. See https://advisories.egi.eu/Advisory-EGI-SVG-2023-53.

## 1.8.2p1 (2023-07-04)

### Fixes

This release fixes an XSS vulnerability in 1.8.2. See https://advisories.egi.eu/Advisory-EGI-SVG-2023-20.

## 1.8.2 (2023-05-31)

### Added

* Introduced new admin scopes in order to access IAM API endpoints #562
    * **Note**: From this release, an administrator access token is not enough to have full access to IAM API endpoints. The added scopes (`iam:admin.read` and `iam:admin.write`) are now needed.
* Bump Spring-Boot version to 2.6.14 #593 

### Fixed

* Fix refresh token lifetime value in case of client credentials or implicit grant types #582
* Add missing check on challenge code method for PKCE #583 
* Fix lifecycle end-time for suspended account #585
* Cosmetic Group Manager dashboard fix #587
* Properly update OAuth scope list in model after scope policies evaluation #588


## 1.8.1p2 (2023-09-21)

This release fixes a privilege escalation present in all previous IAM releases. See https://advisories.egi.eu/Advisory-EGI-SVG-2023-53.

## 1.8.1p1 (2023-07-04)

### Fixes

This release fixes an XSS vulnerability in 1.8.1. See https://advisories.egi.eu/Advisory-EGI-SVG-2023-20.

## 1.8.1 (2023-02-28)

### Added

* Add scope management to IAM dashboard https://github.com/indigo-iam/iam/pull/500
* Add the groups view for the group managers https://github.com/indigo-iam/iam/pull/536
* Support for AARC-G069 guideline https://github.com/indigo-iam/iam/pull/553

### Fixed

* Fix /devicecode endpoint in cors endpoint matchers https://github.com/indigo-iam/iam/pull/535
* Do not raise exception when incorrect scope policy https://github.com/indigo-iam/iam/pull/526
* Fix bug when updating user fields https://github.com/indigo-iam/iam/pull/512
* Do not allow IAM to issue RT to users with expired AUP https://github.com/indigo-iam/iam/pull/503
* Remove orphans from database https://github.com/indigo-iam/iam/pull/547
* Prevent VOMS aa from issuing ACs when AUP has expired https://github.com/indigo-iam/iam/pull/552
* Do not allow token refresh for disabled users https://github.com/indigo-iam/iam/pull/570
* Do not allow disabled users to log in with x509 certificate https://github.com/indigo-iam/iam/pull/571
* Apply the UsernameValidator whenever a username can be updated (e.g. SCIM API) https://github.com/indigo-iam/iam/pull/572
* Fix unnamed clients and add missing edit button into clients view https://github.com/indigo-iam/iam/pull/573

### Changed

* Remove health endpoints forward https://github.com/indigo-iam/iam/pull/567
* Disable register MITREid endpoint for Dynamic Client Registration https://github.com/indigo-iam/iam/pull/567
* Change default refresh token lifetime from infinity to 30 days https://github.com/indigo-iam/iam/pull/567
* Add '@' and '.' as allowed characters for a registered username https://github.com/indigo-iam/iam/pull/572

### Notes

The `/health` endpoint and its children have been moved to `/actuator/health` base path since IAM v1.8.0. Since IAM v1.8.1 the forward to the old endpoints has been removed.

## 1.8.0 (2022-09-08)

This release introduces several new supported features and
fixes several bugs for the IAM login service.

### Added

* Spring boot migration to version 2.6.6
* Upgrade flyway to version 7.15.0
* New clients management page for administrators on IAM dashboard
* New clients registration page for users on IAM dashboard
* Support for JWT-based client-authN
* New Cache-Control to `/jwk` endpoint
* Support for AARC G021 guideline
* Support for AARC G025 guideline
* Persistence layer migrations for MFA support
* Group labels in user home page
* New consent page

### Fixed

* Fix group names according to AARC G002
* Fix update button bug
* Fix tokens page failure following a username update
* Fix tokens page failure due to a client deletion
* Fix pagination in tokens component in IAM dashboard
* Fix scope caching on client update
* Fix validation for user's image URL
* Fix support for JWK configuration
* Fix missing `wlcg.groups` in userinfo response

### Changed

* `IAM_USE_FORWARDED_HEADERS` configuration variable has been deprecated due to the Spring update and replaced by `IAM_FORWARD_HEADERS_STRATEGY`. It can be set to ```native``` or ```none```. The same for the Test Client application, where `IAM_CLIENT_USE_FORWARDED_HEADERS` becomes `IAM_CLIENT_FORWARD_HEADERS_STRATEGY`
* The `/health` endpoint has been moved to `/actuator/health`. It is still duplicated in the former endpoint, but well be removed in future releases

### Deprecated

* Manage Clients MitreID page for administartors
* Self-service Client Registration MitreID page for users

## 1.7.2 (2021-12-03)

This release provides a single dependency change for the IAM login service

### Added

* Upgrade flyway to version 4.2.0. This is needed to enable a smooth transition to the flyway version that will come with IAM v1.8.0 (which moves to Spring boot 2.5.x) (#443)

## 1.7.1 (2021-09-13)

This release provides changes and bug fixes to the IAM test client application.

### Added

This release provides changes and bug fixes to the IAM test client application.

### Added

- The IAM test client application, in its default configuration, no longer
  exposes tokens, but only the claims contained in tokens. It's possible to
  revert to the previous behavior by setting the `IAM_CLIENT_HIDE_TOKENS=false`
  environment variable (#414)

### Fixed

- A problem that prevented the correct behaviour of the IAM test client has
  been fixed (#415)

## 1.7.0 (2021-09-02)

### Added

- IAM now enforces intermediate group membership (#400)

- Support for X.509 managed proxies (#356)

- Characters allowed in username are now restricted to the UNIX valid username
  characters (#347)

- Support for including custom HTML content at the bottom of the login page has
  been added (#341)

- Improved token exchange flexibility (#306)

- CI has been migrated from travis to Github actions (#340)

- IAM now allows to link ssh keys to an account (#374)

### Fixed

- A problem that prevented the deletion of dynamically registered clients under
  certains conditions has been fixed (#397)

- Token exchange is no longer allowed for single-client exchanges that involve
  the `offline_access` scope (#392)

- More flexibility in populating registration fields from SAML authentication
  assertion attributes (#371)

- A problem with the userinfo endpoint disclosing too much information has been
  fixed (#348)

- A problem which allowed to submit multiple group requests for the same group
  has been fixed (#351)

- A problem with the escaping of certificate subjects in the IAM dashboard has
  been fixed (#373)

- A problem with the refresh of CRLs on the test client application has been
  fixed (#368)

### Documentation

- The IAM website and documentation has been migrated to a site based on
  [Google Docsy][docsy], including improved documentation for the SCIM, Scope
  policy and Token exchange IAM APIs (#410)

## 1.6.0 (2020-07-31)

### Added

- IAM now supports multiple token profiles (#313)

- IAM now implements basic account lifecycle management (#327)

- It is now possible to disable local authentication and only rely on brokered
  authentication (#330)

- The editing of user profile information can now be disabled (#329)

- IAM can now be configured to require authentication through an external
  identity provider at registration time (#328)

- IAM now stores and manages a URL pointing to the AUP document instead of
  storing the AUP text in the database (#287)

- IAM now allows to customize the organization logo size presented in login and
  other pages (#280)

### Fixed

- A race condition that could lead to SAML login being blocked has been fixed
  (#334)

- The applicant username is now included in the registration confirmation email
  (#325)

- The "link external account" button is now disabled when no external IdP is
  configured (#323) and the registration page does not mention external IdPs
  when none are configured (#322)

- A bug in the pagination handling of "Add to group" dialog has been fixex
  (#318)

- The token management API no longer shows registration tokens (#312)

- The token management API no longer exposes token values to privileged users
  (#308)

- IAM no longer requires client authentication for the device code grant (#316)

- A bug that prevented adding users to an IAM instance from the dashboard when
  registration is disabled has been fixed (#326)

## 1.5.0 (2019-10-25)

### Added

- It is now possible to configure multiple external OpenID Connect providers
  (#229)

- IAM now supports group managers (#231). Group managers can approve group
  membership requests.

- It is now possible to define validation rules on external SAML and OpenID
  Connect authentications, e.g., to limit access to IAM based on entitlements
  (#277)

- Real support for login hint on authorization requests: this feature allows a
  relying party to specify a preference on which external SAML IdP should be
  used for authentication (#230)

- Improved scalability on user and group search APIs (#250)

- IAM supports serving static local resources (#288); this support can be used,
  for instance, to locally serve custom logo images (#275)

- Actuator endpoints can now be secured more effectively, by having dedicated
  credentials for IAM service deployers (#244)

- It is now possible to configure IAM to include the scope claim in issued
  access tokens (#289)

- Support for custom local SAML metadata configuration (#273)

- Improved SAML configuration flexibility (#292)

### Fixed

- Stronger validation logic on user-editable account information (#243)

- EduPersonTargetedID SAML attribute is now correctly resolved (#253)

- The token management API now supports sorting (#255)

- Orphaned tokens are now cleaned up from the database (#263)

- A bug that prevented the deployment of the IAM DB on MySQL 5.7 has been
  resolved (#265)

- Support for the OAuth Device Code flow is now correctly advertised in the IAM
  OpenID Connect discovery document (#268)

- The device code default expiration is correctly set for dynamically
  registered clients (#267)

- The `updated_at` user info claim is now correctly encoded as an epoch second
  (#272)

- IAM now defaults to transient NameID in SAML authentication requests (#291)

- A bug in email validation that prevented the use of certain email addresses
  during registration has been fixed (#302)

## 1.4.0 (2018-05-18)

### Added

- New paginated user and group search API (#217)

- Support for login hint on authorization requests: this feature allows a
  relying party to specify a preference on which external SAML IdP should be
  used for authentication (#230)

- Doc: documentation for the IAM group request API (#228)

### Fixed

- A problem that caused the device code expiration time setting to 0 seconds
  for dynamically registered clients has been fixed (#236)

- Dashboard: the tokens management section now shows a loading modal when
  loading information (#234)

- Notification: a problem that caused the sending of a "null" string instead of
  the IAM URL in notification has been fixed (#232)

## 1.3.0 (2018-04-12)

### Added

- New group membership requests API: this API allows user to submit requests
  for membership in groups, and provide administrators the ability to
  approve/reject such requests. Support for the API will be included in the IAM
  dashboard in a future release (#200)

- IAM now includes additional claims in the issued ID token:
  `preferred_username`, `email`, `organisation_name`, `groups` (#202)

- IAM now can be configured to include additional claims in the issued access
  tokens: `preferred_username`, `email`, `organisation_name`, `groups`. This
  behaviour is controlled with the `IAM_ACCESS_TOKEN_INCLUDE_AUTHN_INFO`
  environment variable (#208)

### Fixed

- Dashboard: a problem that prevented the correct setting of the token exchange grant for
  clients has been fixed (#223)

- Dashboard: protection against double clicks has been added to approve/reject requests
  buttons (#222)

- Dashboard: a broken import has been removed from the IAM main page (#215)

- A problem in the tokens API that prevented the filtering of expired tokens
  has been fixed (#213)

- Dashboard: token pagination is now correctly leveraged by the IAM dashboard
  in the token management page (#211)

- Dashboard: OpenID connect account manangement panel is now hidden when Google
  authentication is disabled (#206)

- Dashboard: SAML account management panel is now hidden when SAML
  authentication is disabled (#203)

## 1.2.1 (2018-03-01)

### Changed

The token management section in the dashboard introduced in 1.2.0 has been
disabled due to performance issues in the token pagination code. We will add
the interface back as soon as these issues are resolved (#211). 

## 1.2.0 (2018-03-01)

### Added

- IAM documentation has been migrate from Gitbook to its [own dedicated
  site][iam-docs] on Github pages

- IAM now provides a token management section in the dashboard that can be used
  by administrators to view active tokens in the system, filter tokens (by user
  and client) and revoke tokens (#161)

- IAM now provides an Acceptable Usage Policy (AUP) API that can be used to require
  that users accept the AUP terms at registration time or later (#86)

- IAM now exposes the 'iss' claim in the response retuned by the token
  introspection endpoint (#58)

### Fixed

- IAM now provides user-friendlier X.509 authentication support. When a client
  certificate is found linked to the TLS session, IAM  displays
  certificate information and a button that can be used to sign in
  with the certificate (#193)
- Admin-targeted email notifications that result from membership requests now
  include the contents of the _Notes_ field (#190)
- Tokens linked to an account are now removed when the account is removed
  (#204)

### Changed

- IAM now depends on MitreID connect v. 1.3.2.cnaf.rc0 (#180)

## 1.1.0 (2017-9-29)

### Added

- The login button text can now be customised for local (#185) and SAML
  login (#177)
- A privacy policy can now be linked to the IAM login page (#182)
- Improved error pages rendering (#178)
- SAML metadata can now be filtered according to certain conditions (e.g.,
  SIRTFI compliance)
- The organisation name is now included in the IAM dashboard top bar (#186)
- IAM now implements a scope policy management API that allows to restrict the
  use of OAuth scopes only to selected users or group of users (#80)

### Fixed

- IAM now correctly enforces SAML metadata signature checks (#175)
- The subject of IAM notification messages now includes the organisation name
  (#163)
- EPPN is used as username for users registered via SAML (#188)

## 1.0.0 (2017-8-31)

This release provides improvements, bug fixes and new features:

- IAM now supports hierarchical groups. The SCIM group management API has been
  extended to support nested group creation and listing, and the IAM dashboard
  can now leverage these new API functions (#88)
- IAM now supports native X.509 authentication (#119) and the ability to
  link/unlink X.509 certificates to a user membership (#120)
- IAM now supports configurable on-demand account provisioning for trusted SAML
  IDPs; this means that the IAM can be configured to automatically on-board
  users from a trusted IdP/federation after a succesfull external
  authentication (i.e. no former registration or administration approval is
  required to on-board users) (#130)
- IAM now provides an enhanced token management and revocation API that can be
  used by IAM administrators to see and revoke active tokens in the system (#121)
- Account linking can be now be disabled via a configuration option (#142)
- IAM dashboard now correctly displays valid active access tokens for a user
  (#112) 
- A problem that caused IAM registration access tokens to expire after the
  first use has been fixed (#134)
- IAM now provides an endpoint than can be used to monitor the service
  connectivity to external service (ie. Google) (#150)
- Improved SAML metadata handling (#146) and reloading (#115)
- Account linking can now be disabled via a configuration option (#142)
- The IAM audit log now provides fine-grained information for many events
  (#137)
- The IAM token introspection endpoint now correctly supports HTTP form
  authentication (#149)
- Notes in registration requests are now required (#114) to make life easier
  for VO administrators that wants to understand the reason for a registration
  request
- Password reset emails now contain the username of the user that has requested
  the password reset (#108)
- A stronger SAML account linking logic is now in place (#116)
- Starting from this release, we provide RPM and Deb packages (#110) and a
  puppet module to configure the IAM service (#109)
- The spring-boot dependency has been updated to version 1.3.8.RELEASE (#144)
- An issue that prevented access to the token revocation endpoint has been
  fixed (#159)

## 0.6.0 (2017-3-31)

This release provides improvements and bug fixes:

- IAM now implements an audit log that keeps track of all interesting security
  events (#79)
- Password grant logins are now correctly logged (#98)
- The MitreID logic for resolving user access and refresh token has been
  replaced with a more efficient implementation (#94)
- Audience restrictions can be enforced on tokens obtained through all
  supported OAuth/OIDC flows (#92)
- The tokens and site approval cleanup periods are now configurable (#96)

## 0.5.0 (2016-12-6)

This release provides new functionality and bug fixes:

- It is now possible for users to link external authentication accounts
  (Google, SAML) to the user IAM account (#39)
- It is now possible to register at the IAM starting from an external
  authentication (#44)
- The IAM now exposes an authority management endpoint (integrated in the
  dashboard) that allows to assign/remove administrative rights to/from users
  (#46)
- The token exchange granter now enforces audience restrictions correctly (#32)
- It is now possible to set custom SAML maxAssertionTime and
  maxAuthenticationAge to customize how the SAML filter should check incoming
  SAML responses and assertions (#65)
- Improved token exchange documentation (#51,#52)
- The IAM now includes spring boot actuator endpoints that allow fine-grained
  monitoring of the status of the service (#62)
- Group creation in the dashboard now behaves as expected (#34)
- Editing first name and other information from the dashboard now behaves as
  expected (#57)
- The IAM now provides a refactored SAML WAYF service that remembers the identity
  provider chosen by the user (#59)
- The overall test coverage has been improved

## 0.4.0 (2016-09-30)

This release provides new functionality and some fixes:

- Groups are now encoded in the JSON returned by the IAM /userinfo
  endpoint as an array of group names.
- Group information is also exposed by the token introspection endpoint
- External authentication information (i.e. when a user authenticates with
  Google or SAML instead of username/password) is now provided in the JSON
  returned by the /userinfo endpoint
- The first incarnation of the administrative dashboard is now included in the
  service 
- The first incarnation of the registration service is now included. The
  registration service implements a "self-register with admin approval"
  registration flow 
- User passwords are now encoded in the database using the Bcrypt encoder
- A password forgotten service is now provided

More information about bug fixes and other developments can be found on
our [JIRA release board][jira-v0.4.0]

## 0.3.0 (2016-07-12)

This is the first public release of the INDIGO Identity and Access Management
Service.

The IAM is an OpenID-connect identity provider which provides:

- OpenID-connect and OAuth client registration and management (leveraging and
  extending the [MitreID connect server][mitre] functionality
- [SCIM][scim] user and group provisioning and management
- A partial implementation of the [OAuth Token Exchange draft
  standard][token-exchange] for OAuth token delegation and impersonation

The IAM is currently released as a [Docker image][iam-image] hosted on
Dockerhub.

Documentation on how to build and run the service can be found in the [IAM
GitBook manual][gitbook-manual] or on [Github][github-doc].

[iam-docs]: https://indigo-iam.github.io/docs
[iam-image]: https://hub.docker.com/r/indigodatacloud/iam-login-service
[mitre]: https://github.com/mitreid-connect/OpenID-Connect-Java-Spring-Server
[scim]: http://www.simplecloud.info
[token-exchange]: https://tools.ietf.org/html/draft-ietf-oauth-token-exchange-05
[gitbook-manual]: https://www.gitbook.com/book/andreaceccanti/iam/details
[github-doc]: https://github.com/indigo-iam/iam/blob/master/SUMMARY.md
[jira-v0.4.0]: https://issues.infn.it/jira/browse/INDIAM/fixforversion/13811 
[docsy]: https://github.com/google/docsy
