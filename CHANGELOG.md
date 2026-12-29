# Changelog

## [0.19.2](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.19.1...v0.19.2) (2026-12-29)


### Dependencies

* **deps-dev:** bump com.microsoft.playwright:playwright ([1d756c1](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/1d756c1f485cf2587bc8dd9283db16eede6a948a))
* **deps-dev:** bump org.apache.httpcomponents.client5:httpclient5 ([41a3471](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/41a34712a86e61a74cd36f11e10f2f563769ab90))
* **deps:** bump ch.qos.logback:logback-classic from 1.6.8 to 1.6.10 ([cd8d9e0](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/cd8d9e03a62b9fe7df17e3142c5d8c26bbf16650))
* **deps:** bump org.apache.maven.plugins:maven-source-plugin ([4ca5da2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/4ca5da20711feb36176ea975184b119a063d879a))

## [0.19.1](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.19.0...v0.19.1) (2026-12-21)


### Bug Fixes

* follow redirects when loading CRLs ([2a20363](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/2a20363bdf1c615f0037ce391b9279f846a8e7f5))


### Dependencies

* **deps-dev:** bump org.apache.httpcomponents.client5:httpclient5 ([fddd36b](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/fddd36bd362a2093f67a967dfb7b0743b2bc0370))
* **deps-dev:** bump org.apache.maven.plugins:maven-failsafe-plugin ([819aa36](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/819aa367e42f425f0c3cc4b2ffc959172f848f68))
* **deps:** bump org.apache.maven.plugins:maven-surefire-plugin ([0414d85](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0414d857d1b8121cccc30ec6580bd4032e6fd998))

## [0.19.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.18.1...v0.19.0) (2026-12-10)


### Features

* **oid4vp:** let subclasses handle a failed or refused presentation ([0b7172d](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0b7172dd31d52f9ccaf8b6f046c58232655588dc))


### Dependencies

* **deps-dev:** bump com.microsoft.playwright:playwright ([480b26b](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/480b26b9dab11b43e55228f9642a5d53118fd868))

## [0.18.1](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.18.0...v0.18.1) (2026-11-30)


### Bug Fixes

* **subject-binding:** offer the subject credential after a sign-in with another identity provider ([d027ef7](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/d027ef7007afe2255f2863b84bd5b7b8c0707fd1))

## [0.18.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.17.0...v0.18.0) (2026-11-27)


### Features

* **oid4vp:** dedicated realm key for reference binding ([9b86869](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/9b8686924dddaa990158c3079817f964d1fa7b7f))
* **oid4vp:** link wallet during registration ([e0318ed](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e0318ed17af79eb01c3ab6a71653b031549a1f5b))
* **oid4vp:** random subject for each binding ([3a7e6ea](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/3a7e6ea46d2fc7843a5b20dd4b751d75494f1606))


### Dependencies

* **deps-dev:** bump com.microsoft.playwright:playwright ([9c4448a](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/9c4448aa86da658bc6fa0d16dbfb48a44fc418ab))
* **deps-dev:** bump com.microsoft.playwright:playwright ([91ce02c](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/91ce02c9fa28ca7ca7383bd1eb05d3ba34c72251))
* **deps-dev:** bump io.github.dominikschlosser:testcontainers-eudi ([14362da](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/14362da70ccfe2b08b432f36657cefbe77e8dc52))
* **deps-dev:** bump net.bytebuddy:byte-buddy-agent ([ea18331](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/ea1833197f5b083b13637401365f17cc431d8f9f))
* **deps:** bump ch.qos.logback:logback-classic from 1.6.6 to 1.6.8 ([b7df2d2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/b7df2d2f6ca053d163667c5a07b06385c3c1e716))
* **deps:** bump com.diffplug.spotless:spotless-maven-plugin ([73f9f9e](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/73f9f9ebb756ddd0183f41945744d415484fb2e2))
* **deps:** bump com.diffplug.spotless:spotless-maven-plugin ([b8e03b8](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/b8e03b8fb8b8b710f87f94809143ee4232c63fc2))
* **deps:** bump org.keycloak:keycloak-admin-client ([70b2fd2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/70b2fd23aed77f4e078ee3cbd82c12fa33f26e9f))
* **deps:** bump the bouncycastle group with 4 updates ([0304305](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0304305aa5304206fbea293adb8eb63b08421de6))
* **deps:** bump the keycloak group across 1 directory with 4 updates ([0d76179](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0d7617985c85e2e5d74ba5e406ae68e2b6b41d35))

## [0.17.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.16.1...v0.17.0) (2026-11-09)


### Features

* add a CRL verifier for issuer chains ([fa791dd](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/fa791dd0f6a4db3875809ef9febb0c7017b23054))
* add CRL settings to trust list providers ([90841f2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/90841f267caef6b2dde392fa27c58697b8b4f070))
* add security events on Keycloak IdP events ([c2f9215](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/c2f921548a1321f6b8ac149b04cde95d1fb72f90))
* check issuer chains against CRLs ([8e56fcb](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/8e56fcb7e7df7aab4d6049bae0306f2cd5a94db6))
* fire security events from the login flow ([19400ca](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/19400ca6bb8222393a03f989d4eb26928d2ad28d))
* report status list revocation and outages ([bd079f7](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/bd079f73b10e4c4b2802528febcae6983c6d8dce))


### Bug Fixes

* claim the state for the first presentation ([514818a](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/514818a68f574157689bb8e709eed5a86edc823d))
* honor trust list NextUpdate and service statuses ([762dcb7](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/762dcb76714e5fb82b96c1befba6b2c66b27c4e7))
* mark the encrypted request object with cty JWT ([34edae6](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/34edae685d0fd44c04ee46a6282d06d34a70b6d3))
* report trust list outages as server failures ([80ced6c](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/80ced6ceb0ccce0cd8788869ac95abf326ceefa8))
* require a docType in the mDoc MSO ([2472d33](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/2472d3396d9ae025954b43e2a06dd1b931c350b5))
* require integer status list bits ([a03b40d](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/a03b40dc8e877e2b36c3364d9bfa3250129ad0b4))
* separate the trust list cache per provider ([cd5a3da](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/cd5a3dac45921eb99dbc2afbbb04ad9502d0b31c))
* validate cache times and the LoTE type ([af04e48](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/af04e48b48293afe9bfec68505e9e223815dce4f))
* verify trust lists with pinned signer keys only ([a179519](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/a1795198886264ed4e0325121747954c3a9102bb))


### Dependencies

* **deps-dev:** Bump com.microsoft.playwright:playwright ([6e44270](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/6e4427084b664be1fe577edd8b8f01770223de59))
* **deps-dev:** Bump io.github.dominikschlosser:testcontainers-eudi ([874b665](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/874b66550b13180c71df9d22cd90c71b264b2e6a))
* **deps-dev:** Bump net.bytebuddy:byte-buddy-agent ([e326954](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e3269542e6867d749cb60e46a0e0c4d1df13022d))
* **deps-dev:** Bump org.apache.httpcomponents.client5:httpclient5 ([ad43e0a](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/ad43e0a7b0fb2467a33d19482ba0fb095ed604e6))
* **deps-dev:** Bump org.apache.maven.plugins:maven-failsafe-plugin ([6edd56e](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/6edd56e0795fbc9b7910ec759f6a971344b4943a))
* **deps-dev:** Bump org.jacoco:jacoco-maven-plugin ([3f2bd54](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/3f2bd54d4766108b20f5a7d054deb960aba48038))
* **deps:** Bump ch.qos.logback:logback-classic from 1.6.3 to 1.6.6 ([9532879](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/9532879371300611f1e31ba66d975be8748ff039))
* **deps:** Bump com.diffplug.spotless:spotless-maven-plugin ([938f073](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/938f0732c9f162c2302d2d8c7af925b4a1a9b715))
* **deps:** Bump org.apache.maven.plugins:maven-surefire-plugin ([2d34f89](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/2d34f89ad12417f445a01043c9f7afdf93541691))
* **deps:** Bump org.junit.jupiter:junit-jupiter from 6.1.1 to 6.1.3 ([f162ba2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/f162ba2ab0a6f42d9c814534f9bad41c33165234))
* **deps:** Bump org.projectlombok:lombok from 1.18.44 to 1.18.48 ([73cf3ff](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/73cf3ff8c97e23d682ff86a8e144071cda4aa8a7))
* **deps:** Bump the bouncycastle group with 4 updates ([e04e477](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e04e47753f8476fe4d005f7a29fffc0ebb3dea67))


### Documentation

* rewrite the docs in plain wording ([d417777](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/d41777726b9e8624abf23580d36ad8b447133d7e))

## [0.16.1](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.16.0...v0.16.1) (2026-10-22)


### Bug Fixes

* set session code to enable "log in with other provider" in the oid4vp ui ([0a17329](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0a1732921cb7a6ea065f8f025897200c5e194587))

## [0.16.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.15.0...v0.16.0) (2026-10-21)


### Features

* accept SEC1 EC private keys in the verifier certificate PEM ([b4c80f1](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/b4c80f17135bafe2bf0064ef6b07733609368c8c))
* make the reference binding claim name configurable ([d823c5a](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/d823c5accf2580d00dcfcf5c33477bf1e2d99c5c))


### Bug Fixes

* end every wallet login state when the login completes ([0418478](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0418478a592553d4c6bb990ec1fec1660272c250))
* end evicted wallet login states like the states of a completed login ([70f93a2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/70f93a264601f973fe15f616fd976f530bc3406d))
* read the credential status only from the top-level status claim ([20730fc](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/20730fcfcd0f6e0b639fa26567750533dbcddff3))
* require the client_id as the key binding JWT audience ([a1a9931](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/a1a9931a652ec1d0ad043f4cd703bfc0c30d1cb1))
* require the SD-JWT VC typ on the issuer-signed JWT ([b96afa1](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/b96afa1b0bab6f99c474a5d7966ffc06f4e7f4e0))

## [0.15.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.14.0...v0.15.0) (2026-10-19)


### Features

* add OID4VP presentation authenticator and required action ([35d7442](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/35d74423752e0e422ea310a996ed9ce84aaa962b))
* update to Keycloak 26.8 ([cfb5d1a](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/cfb5d1a0843710df92a723027f2875ea1a9d44bb))
* validate X.509 chains with the trust providers for Keycloak trust material consumers ([66b320d](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/66b320d7f52ea19f5b810ba4d44aef85e001c428))


### Bug Fixes

* set LoA in the keycloak session ([94b93fa](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/94b93faf249dc6c857bf128a8b3a0bf24ac63c08))

## [0.14.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.13.4...v0.14.0) (2026-10-16)


### Features

* expire wallet request URIs per flow and offer fresh links from the login page ([fb0b801](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/fb0b801267b96fc652ec68f05f8ac60e44c1c1aa))


### Dependencies

* **deps-dev:** Bump com.microsoft.playwright:playwright ([6f83650](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/6f83650715b799529032be7ba05bf6049c9487fb))
* **deps:** Bump org.apache.maven.plugins:maven-compiler-plugin ([e9099d8](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e9099d8ca6fb593ceb08d3ce35f357c65ad8b3ad))

## [0.13.4](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.13.3...v0.13.4) (2026-10-06)


### Bug Fixes

* apply clock skew setting to status list exp ([cf81079](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/cf81079594dc8c7ea82e8721f3435c3789b1c748))

## [0.13.3](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.13.2...v0.13.3) (2026-10-05)


### Bug Fixes

* improve error logging ([4688e40](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/4688e40b987a0ea55d530356ad06a87f5ea1c78b))

## [0.13.2](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.13.1...v0.13.2) (2026-09-28)


### Bug Fixes

* make SAN-&gt;iss match check optional (as it does not work with real wallets) ([d7690bd](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/d7690bd2ada4e30deb54d1f7cac4f6c5c98a3511))

## [0.13.1](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.13.0...v0.13.1) (2026-09-25)


### Bug Fixes

* multiple security review fixes ([2fca089](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/2fca08921ff32877e003afc6bbac6a0f37e29725))


### Dependencies

* **deps-dev:** bump net.bytebuddy:byte-buddy-agent ([#180](https://github.com/ba-itsys/keycloak-extension-oid4vp/issues/180)) ([1dcc704](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/1dcc70450fa769c7407097d245c8ec41e77f9ac0))
* **deps-dev:** bump org.apache.httpcomponents.client5:httpclient5 ([#179](https://github.com/ba-itsys/keycloak-extension-oid4vp/issues/179)) ([eec4cbb](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/eec4cbba1f31c1abb94f41cb414e81ebdd98385d))
* **deps:** bump keycloak.version from 26.7.1 to 26.7.3 ([#166](https://github.com/ba-itsys/keycloak-extension-oid4vp/issues/166)) ([4b23355](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/4b233559e975e372a5a41e775353e6245cef3817))
* **deps:** bump org.keycloak.testframework:keycloak-test-framework-bom ([#167](https://github.com/ba-itsys/keycloak-extension-oid4vp/issues/167)) ([65566b3](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/65566b34087770c538e98934f5bfd66a4c340372))


### Documentation

* add contributing guidelines to README ([92673f4](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/92673f49b0469046d2528c0e2ce220dc11133e54))

## [0.13.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.12.0...v0.13.0) (2026-09-03)


### Features

* accept credentials of derived types ([7e6d1ad](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/7e6d1ad8cc20081b44bd67d9d274c4d529bffbe7))
* accept several VCTs per DCQL credential entry with type-scoped trust selection ([642f179](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/642f17937a7bef8191bb5c23c7036414f0713b07))
* alternative claim paths with generated claim sets, readable DCQL claim ids, eudi-dev 2.3.2 ([d3145fa](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/d3145faf575ce4aecc2fce72a49ca21a6ed8597e))

## [0.12.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.11.1...v0.12.0) (2026-08-27)


### Features

* add loa-per-flow mapper and conditional same/cross device activation per loa ([0cb77dc](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0cb77dc800f7ee5bf518c5b95fdc8690a140215d))

## [0.11.1](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.11.0...v0.11.1) (2026-08-24)


### Bug Fixes

* javadoc ([1b7359d](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/1b7359db4ea71f770fab7c5bed7eff123597a137))

## [0.11.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.10.0...v0.11.0) (2026-08-24)


### Features

* support Base64 encoded values for PEM and JSON identity provider config ([3003f28](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/3003f28b0900aba6bee28c4f066dbfe01d792c4d))


### Bug Fixes

* include URL and HTTP status in trust list, status list and issuer metadata fetch failures ([807f05d](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/807f05de8d9d59d7634ae721bea3047d26ed63a0))

## [0.10.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.9.5...v0.10.0) (2026-08-21)


### Features

* add switch for error handling redirect/error response ([ecf0a56](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/ecf0a567884b9dc2a41a1882692b0d344767d3b1))

## [0.9.5](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.9.4...v0.9.5) (2026-08-21)


### Bug Fixes

* etsi-tl nextupdate date format test bug ([086b441](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/086b441abf46edf72edb4a3686beaf70cb59bfea))

## [0.9.4](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.9.3...v0.9.4) (2026-08-21)


### Bug Fixes

* classloader problem if using with cassandra extension ([28e5811](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/28e5811ce1d771d388a876beb7d06a2a66151b8e))
* redirect to wallet on errors to go to frontchannel ([e3f926b](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e3f926babbb78bce28ac58f90608fdd2537f5377))
* remove vetoed, add beans.xml ([c44572b](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/c44572b227d9d762a5f9d63b5442ac214364943d))
* return the user to the login page when a presentation is rejected ([96d3be4](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/96d3be4575534110094dfa3f0c97160f70f42494))
* stop an abandoned login attempt from deciding the live one ([44acbfa](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/44acbfa088d5e8672ea02389a1feaf9466bdc00c))
* stop answering GET on the response URI ([e66a559](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e66a5594e5e90ee56f18e10a836361d690877915))

## [0.9.3](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.9.2...v0.9.3) (2026-08-20)


### Dependencies

* **deps-dev:** bump com.microsoft.playwright:playwright ([07afaa2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/07afaa2d953b5e554102dd84d5f0239ea5b8b90c))

## [0.9.2](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.9.1...v0.9.2) (2026-08-19)


### Bug Fixes

* advertise only certificate authority key identifiers as trusted authorities ([c2091b1](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/c2091b15f8e6daa1892783b0c92ddf4a7684f6b1))
* choose the wallet request object encryption key by its key type, use and algorithm ([8fc9dc2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/8fc9dc291e13439473901f39e5bdd740d8183d25))
* key the status list cache by its trust material and bound its size ([6c837fd](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/6c837fd2ce3f2551acbcb90c1710e56cf904d546))
* negotiate request object encryption only from request_object_encryption_enc_values_supported ([f276930](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/f2769309e7a7b67acf10f0f7e97b8fdfe2d28e87))
* read the request object encryption method from the request object metadata parameter ([629d8a7](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/629d8a74944183358af471c16cc96e94027a7da5))
* reject an mdoc presentation whose MSO states no validity and honor the clock skew ([b01431b](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/b01431b3ffdc54e922e225f8d49e6915479cb0e1))
* reject credentials on trust configuration drift and harden verifier configuration ([dfd0ef8](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/dfd0ef889ea3aef441a07d84a285975520b0dfdd))
* request each claim of a DCQL credential query once ([e3a2aa5](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e3a2aa51446edbb6eb504f006548aa921644d54c))
* serve the signed request object when wallet_metadata names no encryption key ([1b3a1cf](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/1b3a1cfaccba0f6d698877c55d1cc111e414bdf5))
* serve the stored DCQL snapshot and require encrypted wallet error responses ([71bf500](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/71bf5005a004b1af7f46bebed4ac6c837a73af10))
* verify mdoc value digests with the digest algorithm the MSO declares ([87c415a](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/87c415a30ef8b54fd378c432652bd9dc666e8582))


### Dependencies

* **deps:** bump ch.qos.logback:logback-classic from 1.5.37 to 1.6.3 ([e3ec1e4](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e3ec1e41648d5f026a5f2f52d5b619a4e439cc12))


### Documentation

* align specification citations with OID4VP 1.0 final and RFC 9901 ([7579f83](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/7579f835d2e40b07ae4a689ccfb8c0fa0ee5b2c7))
* describe request object encryption as keyed by the wallet_metadata encryption key ([edfa390](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/edfa390bfc5f8a09cdf6e03a09e06da467efaa1d))
* ground the request object encryption default in the response default of OID4VP ([eeb90fc](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/eeb90fcf108056aad4fb3bf40ccc6adb2fbf78c1))
* state what the verifier accepts beyond OID4VP 1.0 ([419d756](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/419d756d8248fd32f8495bfa663725ddc223a154))

## [0.9.1](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.9.0...v0.9.1) (2026-08-17)


### Bug Fixes

* allow no trusted_authorities in dcql, dont auto-use etsi_tl as default ([0063187](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0063187b62e91ffc204ff9688266f2e1a74a2bc0))

## [0.9.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.8.0...v0.9.0) (2026-08-17)


### Features

* bind a subject-less OID4VP login to the user and issue the subject credential ([89be497](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/89be497c2cbc42ce79078f3adcbf17920e2acd02))
* replace enforceHaip and SIOP support with explicit protocol settings ([b24cd8f](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/b24cd8f91b8a829a289fc38fc940fd4cbef09ef9))
* resolve the login subject from multiple credentials and add a reference-credential binding SPI ([1b6fa7a](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/1b6fa7a9b8e67b5d65d71bf7d7b54e2af1e071bd))
* resolve trust material per credential and inherit trusted_authorities from trust providers ([24ed4dd](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/24ed4ddca3159b18829b72ea7e24551d2791c9cf))


### Bug Fixes

* enforce mdoc holder binding and fix subject-binding verification gaps ([bdbc2b7](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/bdbc2b708b7ff801d732f2fd327f51385e5a0efa))

## [0.8.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.7.0...v0.8.0) (2026-08-14)


### Features

* credential set support and validation ([610f439](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/610f4391270de4f4d5c96da5d81ff20c6c17a776))

## [0.7.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.6.6...v0.7.0) (2026-08-13)


### Features

* define DCQL claim sets via mapper claim set ids and validate presented claims ([5a06c61](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/5a06c61721738bf2ea2a5458ab13948900b9261b))

## [0.6.6](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.6.5...v0.6.6) (2026-08-04)


### Bug Fixes

* update testcontainers-oid4vc/eudi to 2.0.1 ([86c1ab5](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/86c1ab5301b0e526f968ad44075c12b6ffe4bf3e))

## [0.6.5](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.6.4...v0.6.5) (2026-08-03)


### Bug Fixes

* allow full endpoint uris instead of just wallet schemes ([345acc9](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/345acc9024f71192815266bcdfe3e3e3246fc451))
* failed conformance tests (expired hardcoded cert) + version bump ([3bb8ca2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/3bb8ca29fb78362644cab94fd84aac01a567c363))


### Dependencies

* **deps-dev:** bump net.bytebuddy:byte-buddy-agent ([ee10f2a](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/ee10f2a665264564dcb81f3fecfc822848d10309))
* **deps-dev:** bump org.apache.httpcomponents.client5:httpclient5 ([9b64468](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/9b644686448f47afbd818d9db483d349e2a9bdb8))
* **deps-dev:** bump org.bouncycastle:bctls-jdk18on from 1.83 to 1.84 ([86adb30](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/86adb3040da71be03b56d9c54473c5e088abec79))
* **deps-dev:** bump org.bouncycastle:bctls-jdk18on from 1.84 to 1.85 ([df6f21f](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/df6f21ff7fac41d1140f1f0e7ad5e18efb0ddff1))
* **deps:** bump ch.qos.logback:logback-classic from 1.5.32 to 1.5.37 ([d3381d0](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/d3381d07a2e944f45ce2d6f99ff49bfd0f1d2feb))
* **deps:** bump com.diffplug.spotless:spotless-maven-plugin ([b989877](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/b9898778e1815e70007a83ef614878f137fd1758))
* **deps:** bump org.apache.maven.plugins:maven-surefire-plugin ([c21ca66](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/c21ca6625e8e378bfb01cda4ac4fd87d73131204))
* **deps:** bump org.sonatype.central:central-publishing-maven-plugin ([13b1bb6](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/13b1bb617ee7a6a8cbb27fb4224d64cccfe06cb1))

## [0.6.4](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.6.3...v0.6.4) (2026-07-02)


### Bug Fixes

* harden direct_post-Endpoint by only allowing one successful credential presentation ([5383a18](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/5383a18914c71d94b4b489183d47a57941990350))
* introduce response_code to prevent session fixation attacks ([acb7d07](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/acb7d076946de825a3dc71b8e3215d0b8d89ac70))
* remove useless waiting on conformance suite populating auth endpoint ([e2637a2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e2637a2fe119888b95420628d2d4a59bf9a105ad))
* simplify flow by removing request_handle und use oid4vp state instead ([344ac54](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/344ac54690c4de3fe935196a3534d9181cae8101))


### Dependencies

* **deps-dev:** bump com.microsoft.playwright:playwright ([f3094a2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/f3094a2d7e68c9ffabe9cfccbcc021e22a05218d))
* **deps-dev:** bump org.apache.maven.plugins:maven-failsafe-plugin ([cc9c18f](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/cc9c18f975c412e1554b0a479443baec4711aa03))
* **deps-dev:** bump org.jacoco:jacoco-maven-plugin ([a5dd05e](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/a5dd05eda689cb3d667f14f413dd8fa51f20cbaf))
* **deps:** bump com.diffplug.spotless:spotless-maven-plugin ([0486ced](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0486ced202923218ac6baa3aa99b868e934e0b59))
* **deps:** bump keycloak.version from 26.6.3 to 26.6.4 ([819b75f](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/819b75f44213bb286a2d43f74b0b9ded93155ce1))
* **deps:** bump org.junit.jupiter:junit-jupiter from 6.0.3 to 6.1.1 ([dc23ca1](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/dc23ca1c2d0fb227c7d52573db60275043b39f07))
* **deps:** bump org.keycloak.testframework:keycloak-test-framework-bom ([8809619](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/88096196b183f6c7d189d69a91914b0cf5a9402f))

## [0.6.3](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.6.2...v0.6.3) (2026-06-29)


### Bug Fixes

* correct request object x5c trust anchor and client_metadata advertising ([fcc7d3c](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/fcc7d3cfd6b4b8635a146f3e5dd93a67e654fcd2))


### Dependencies

* **deps-dev:** bump org.bouncycastle:bcutil-jdk18on from 1.83 to 1.84 ([0a21f6c](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0a21f6c670984976758317c5e3cd7eac2a475a2a))

## [0.6.2](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.6.1...v0.6.2) (2026-04-20)


### Bug Fixes

* extract conformance runner, fix conformance test failures ([cc8a227](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/cc8a227ff268b301fda8160736f440113126b3af))
* use keycloak provided sd-jwt framework more extensively ([e608d59](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e608d591bb9504f3118c3b8794d7e9fcee6dd24f))


### Dependencies

* **deps-dev:** bump com.microsoft.playwright:playwright ([103768a](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/103768a16ff6b228b14258b678c57c5fd6a04adb))

## [0.6.1](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.6.0...v0.6.1) (2026-04-10)


### Bug Fixes

* flaky test ([fb96e88](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/fb96e88f49c70da02b65daa382d890a6dac68571))

## [0.6.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.5.3...v0.6.0) (2026-04-09)


### Features

* add loadtest and fix sse stability issues ([64b656c](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/64b656c02e049b4346b47b079471cf4151231837))


### Bug Fixes

* rework SSE to use virtual threads ([063760a](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/063760a70ff24f6b29b7f9a68b4dbbdc792702a5))
* use correct lote trust list shape ([808ed16](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/808ed163be470524afb1088befc3cf79e2fbed7d))

## [0.5.3](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.5.2...v0.5.3) (2026-04-08)


### Bug Fixes

* correctly check state in encrypted wallet responses ([285be0c](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/285be0c7d1049db7db424632aa3d8f066d0ef372))


### Dependencies

* **deps-dev:** bump com.diffplug.spotless:spotless-maven-plugin ([9d2a8a1](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/9d2a8a1dde9b550e5e6ff2e6469e2817603c8cb9))
* **deps-dev:** bump net.bytebuddy:byte-buddy-agent ([ee51b75](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/ee51b750edc0c19cf52ac914939dbdd10d48bf97))

## [0.5.2](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.5.1...v0.5.2) (2026-04-07)


### Bug Fixes

* check LoTEType and Service Type when evaluating trust lists ([d1e24c5](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/d1e24c505e0f6e214bcc1159d2479a9d49517d7f))
* docs and flaky test ([8131710](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/8131710e1e66ad2ab3edb51c3807c3be4527f3ba))
* kid-based signing cert lookup/https statuslist tests ([7859fc8](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/7859fc8f2f1e019287e9813af283d04ead492471))
* parse nested json claim values in mDoc credentials ([b3f1640](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/b3f1640323d2ea71157534b5ae4f894e0f9ce6e1))
* support a single credential type in vp_token ([b7fe9a5](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/b7fe9a59f9d0141c19eda32da33b28e07d2479f5))


### Dependencies

* **deps-dev:** bump org.apache.maven.plugins:maven-compiler-plugin ([2876d23](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/2876d23987a900d09a967d9aa27d1e359decd863))
* **deps-dev:** bump org.apache.maven.plugins:maven-failsafe-plugin ([f75a825](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/f75a8252787831ccc88c25b2a181a4e4474f5d7a))
* **deps:** bump org.projectlombok:lombok from 1.18.42 to 1.18.44 ([15b3d73](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/15b3d7350a17ffe1b378c92b04e11517b2de317f))


### Documentation

* clarify issuer allow-list scope ([3c99bda](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/3c99bda17331d118ea6cbac4fe56e3874a035602))

## [0.5.1](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.5.0...v0.5.1) (2026-03-19)


### Bug Fixes

* birth_place dcql query for mDoc ([e9cfd55](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e9cfd55681e8f11820668b69a73c9d846e0b9512))
* do not include identifying claim in dcql if doNotStoreUsers is active ([9759ae6](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/9759ae6cd3ad4c2091a7b6c17b9bf9ab13c4d375))

## [0.5.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.4.2...v0.5.0) (2026-03-19)


### Features

* move tests to message bundle ([cb41ba0](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/cb41ba0b0c63f50ba08b604378ac821650d1ab5a))


### Bug Fixes

* build uber-jar that packages dependencies for easier installation ([f5deae1](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/f5deae1076d03ef2762431a283f5efb87dc2582f))
* cancel SSE if session is gone ([900ec80](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/900ec809aa91a718258629d37d395ebeac500e46))
* map unresolved sub-claims to null instead of {} ([3aef48e](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/3aef48ed26b91619c2407543557a032671d9f8b9))
* remove unused scripts, simplify sse client-side ([05c0c7b](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/05c0c7b709dc4ef0a09d33db1b4cfaf1daca179d))
* session mapper didnt work correctly ([f82b5e2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/f82b5e2c0745fdff57488c447030ef5dfdfeef22))
* use our own template to remove startSessionPolling ([128d936](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/128d936aa2d61b83b2fb310aec6545f83e7e1829))
* wallet should not be shown as alternate provider in wallet login ([2a66c72](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/2a66c723b089cc0bd8dc8178ad92bf58b4357ecf))

## [0.4.2](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.4.1...v0.4.2) (2026-03-18)


### Bug Fixes

* update to keycloak 26.5.5 ([475f8a8](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/475f8a8599f2b9f20af8d9365f9dfe9a0cbef83d))

## [0.4.1](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.4.0...v0.4.1) (2026-03-18)


### Bug Fixes

* dcql for array disclosures ([1f6be96](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/1f6be966b2b322306444b3af8afc77aa48eed503))

## [0.4.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.3.0...v0.4.0) (2026-03-17)


### Features

* enable transient wallet logins ([671c29a](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/671c29afc6681c36fdcf8a4a940de6278df82948))


### Dependencies

* **deps-dev:** bump net.bytebuddy:byte-buddy-agent ([098bb84](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/098bb844681b0f54dddef18014989c981dfbdce6))
* **deps-dev:** bump org.apache.maven.plugins:maven-surefire-plugin ([ab4e197](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/ab4e197e6874c78295fa75c212e05c79f8dcf886))
* **deps-dev:** bump org.mockito:mockito-core from 5.22.0 to 5.23.0 ([44368f6](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/44368f6d21156297237cb0e7f178a24dfc8ccd66))
* **deps:** bump org.sonatype.central:central-publishing-maven-plugin ([0adb663](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0adb663cd5374d9d1a1e348b7d23fafecb1e7d63))

## [0.3.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.2.0...v0.3.0) (2026-03-11)


### Features

* update request handling, browser flows, and conformance coverage ([089b214](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/089b214f57327b3c692c9728e370b9a5643fe627))


### Bug Fixes

* require auth session cookie matching the request handle for login ([0bfa675](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0bfa675d4724434313e6fad4e0128725f7fc0323))
* tighten HAIP validation and shared flow cleanup ([711cc3b](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/711cc3b1dbfa104c8fba78de269f2f7f58abd20e))


### Dependencies

* **deps-dev:** bump com.diffplug.spotless:spotless-maven-plugin ([a5f0046](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/a5f0046ac92e472fa5244993665daabc0f32fd7c))
* **deps-dev:** bump org.apache.httpcomponents.client5:httpclient5 ([a69e660](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/a69e66055d5061424d6545a3cbcfaee8c5db0122))
* **deps-dev:** bump org.junit.jupiter:junit-jupiter ([e87eca2](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e87eca2388507a292709df0713a09dcc503fb517))
* **deps-dev:** bump org.mockito:mockito-core from 5.21.0 to 5.22.0 ([2cd08ac](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/2cd08ac99040e7fb93cc4482435ced89c9220cd3))

## [0.2.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.1.1...v0.2.0) (2026-03-05)


### Features

* add SIOPv2 support ([a9c9d54](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/a9c9d5486ae69997fb00966664969877dcd9792e))
* add trusted_authorities to dcql optionally ([6d18d60](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/6d18d60e27dc1a97394432233a4b4dfc868ca288))


### Bug Fixes

* advocate all allowed cred signing algs ([0aad724](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/0aad724ef0d6814f310ce9e74f0dd717a18f6f4b))
* trust list verification, cert validity checks, haip in tests ([76ecb6f](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/76ecb6f8793abde0c32f6e4a606cb8f2c40c7ef9))
* use stale trust list (max age configurable), if fetch fails ([2c7ae90](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/2c7ae90688a1dd3b5a8d88bb39bad2c93606204b))

## [0.1.1](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.1.0...v0.1.1) (2026-03-04)


### Bug Fixes

* javadoc ([50aa0c5](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/50aa0c55ad15cf72fa8d02665b5cdc8aeb0f73fd))

## [0.1.0](https://github.com/ba-itsys/keycloak-extension-oid4vp/compare/v0.0.1...v0.1.0) (2026-03-03)


### Features

* add DCQL query builder for auto-generation from mappers ([a6ec703](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/a6ec70357ba29b4ecbf27b5c18d32b1820cb5f10))
* add dev script with sandbox and oid4vc-dev support ([cf34a2f](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/cf34a2fb6465403490eaf303a0924479f4fd92cb))
* add docker-compose and ngrok for local testing ([427819a](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/427819a7168257c1589b1efdc4490ee50780d953))
* add E2E integration tests with testcontainers-oid4vc ([be9016b](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/be9016bc9a6c280d49eb312697bb869b5b243b26))
* add login form template and use Keycloak BOM for dependency management ([976634b](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/976634bf8c4a5acc10fe11dd269397582c1b26a4))
* add mDoc verification ([8ab7155](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/8ab71552635a4855d3cf57b52ead32d000a192f4))
* add OID4VP identity provider configuration model ([9c3ea79](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/9c3ea79bf3a6ddc9b1b87adc4bfd36e32199e93a))
* add OID4VP identity provider mappers ([4174b81](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/4174b81e05fa67f805cf1691b69bc2d01d736d93))
* add request object generation, storage, and QR code service ([45d6f31](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/45d6f31d013854d547a429810033e6514a934aca))
* add SD-JWT verification and VP token processing ([d86535d](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/d86535db0d1cacf6479b3139e1dba9824cff9cd4))
* add status list verification and sandbox fixes ([78caeec](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/78caeec9299085fb726fd6deb8da6d54e90082d8))
* add trust list verification and improve signature validation ([89dbda1](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/89dbda17350b0ee1c0cb48f596e99b050fd85572))
* enforce HAIP ([2d79b64](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/2d79b6473e0bb1f96a97dd90295e5436ade91b3a))
* harden security and simplify configuration ([6b4b6da](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/6b4b6da732332b26aeeb334ef8a3e234e9c01d32))
* implement core identity provider, callback endpoint, x509 auth and verifier info ([78c03f6](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/78c03f6c90603ffe7c60f9af65fda7f28cc94f9a))
* project setup with dependencies and directory structure ([cc8b920](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/cc8b92068504ad2986309b8b1a17898b2acfe061))
* support wallet_metadata / request obj enc ([00f3ecc](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/00f3ecc0e67a91349fcd96670c0803a3075b40ba))


### Bug Fixes

* multi value disclosure, cred/status list sig validation ([07be979](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/07be97925723f73f40fddaae8e446ae0b42a975e))
* review findings ([e08bf8f](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/e08bf8fc32624aedffc5ccbf045b6f6f2ad10c9a))
* session transcript validation (mdoc) ([54d3270](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/54d32700d7859bf8da2d80d9c6a8230bcc436225))
* use theme fragments and remove deprecated SSE timeout ([9beae80](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/9beae801977fc3467a32df67d8f4743c45daecb8))


### Documentation

* add README with configuration reference ([704f0ec](https://github.com/ba-itsys/keycloak-extension-oid4vp/commit/704f0ec11aedc8dab106e20d489918953ef4d2e6))

## 0.0.1 (2025-12-11)


### Miscellaneous Chores

* **ci:** initial setup ([167b97e](https://github.com/ba-itsys/keycloak-extension-wallet/commit/167b97e4392c7090c9b1ef3a25fc6d6d21c27fbf))
