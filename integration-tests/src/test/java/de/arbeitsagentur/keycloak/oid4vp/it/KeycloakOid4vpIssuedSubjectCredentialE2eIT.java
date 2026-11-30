/*
 * Copyright 2026 Bundesagentur für Arbeit
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package de.arbeitsagentur.keycloak.oid4vp.it;

import static org.assertj.core.api.Assertions.assertThat;

import de.arbeitsagentur.keycloak.oid4vp.Oid4vpIdentityProviderConfig;
import de.arbeitsagentur.keycloak.oid4vp.authentication.Oid4vpPresentationAuthenticatorFactory;
import de.arbeitsagentur.keycloak.oid4vp.authentication.Oid4vpPresentationRequiredAction;
import de.arbeitsagentur.keycloak.oid4vp.authentication.Oid4vpSubjectCredentialOffer;
import de.arbeitsagentur.keycloak.oid4vp.binding.ReferenceBindingKeyProvider;
import de.arbeitsagentur.keycloak.oid4vp.event.Oid4vpEventDetails;
import de.arbeitsagentur.keycloak.oid4vp.it.framework.InjectTestWallet;
import de.arbeitsagentur.keycloak.oid4vp.it.framework.TestCertificates;
import de.arbeitsagentur.keycloak.oid4vp.it.framework.TestWallet;
import de.arbeitsagentur.keycloak.oid4vp.it.framework.VciTestWalletConfig;
import de.arbeitsagentur.keycloak.oid4vp.trust.EtsiTrustListIdentityProviderConfig;
import de.arbeitsagentur.keycloak.oid4vp.trust.KeycloakRealmIssuerIdentityProviderConfig;
import io.github.dominikschlosser.eudi.Credential;
import io.github.dominikschlosser.eudi.CredentialFormat;
import io.github.dominikschlosser.eudi.IssueRequest;
import jakarta.ws.rs.core.Response;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.resource.UserResource;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.representations.idm.AuthenticationExecutionRepresentation;
import org.keycloak.representations.idm.AuthenticationFlowRepresentation;
import org.keycloak.representations.idm.AuthenticatorConfigRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.ClientScopeRepresentation;
import org.keycloak.representations.idm.ComponentRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.FederatedIdentityRepresentation;
import org.keycloak.representations.idm.IdentityProviderMapperRepresentation;
import org.keycloak.representations.idm.IdentityProviderRepresentation;
import org.keycloak.representations.idm.KeysMetadataRepresentation;
import org.keycloak.representations.idm.ProtocolMapperRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.keycloak.testframework.annotations.InjectRealm;
import org.keycloak.testframework.annotations.KeycloakIntegrationTest;
import org.keycloak.testframework.realm.ManagedRealm;

/**
 * This Keycloak issues the subject credential itself, so the first presentation arrives without it.
 *
 * <p>The wallet holds the PID alone, which identifies nobody, so the user signs in with a password or
 * with another identity provider, and Keycloak links the login to that account. The credential offer
 * then issues the employee credential. It carries a random subject linked to that account and the
 * reference credential binding of the PID it was issued alongside. The next presentation reaches
 * the same account without a password.
 */
@KeycloakIntegrationTest(config = Oid4vpServerConfig.class)
class KeycloakOid4vpIssuedSubjectCredentialE2eIT extends AbstractOid4vpE2eTest {

    private static final String EMPLOYEE_VCT = "https://kc.example/employee";
    private static final String EMPLOYEE_CREDENTIAL_ID = "employee";
    private static final String CREDENTIAL_CONFIGURATION_ID = "employee-credential";
    private static final String CREDENTIAL_SCOPE = "employee-credential";
    private static final String VCI_CLIENT_ID = VciTestWalletConfig.VCI_CLIENT_ID;
    private static final String USERNAME = "wallet-user";
    private static final String PASSWORD = "wallet-password";
    private static final String FIRST_BROKER_LOGIN_FLOW = "oid4vp first broker login";
    private static final String POST_BROKER_LOGIN_FLOW = "oid4vp post broker login";
    private static final String REALM_ISSUER_TRUST_ALIAS = "keycloak-realm-issuer";
    private static final String KEY_PROVIDER_NAME = "oid4vp-issuer-signing-key";
    // A name other than the default proves that the mapper and the identity provider both follow
    // their setting.
    private static final String REFERENCE_BINDING_CLAIM = "employee_binding";
    private static final String OTHER_IDP_ALIAS = "other-provider";

    @InjectTestWallet(config = VciTestWalletConfig.class)
    TestWallet wallet;

    @InjectRealm(ref = OtherIdentityProviderRealmConfig.REALM, config = OtherIdentityProviderRealmConfig.class)
    ManagedRealm otherProviderRealm;

    @Override
    protected TestWallet wallet() {
        return wallet;
    }

    @Test
    void aPidOnlyLoginIssuesTheSubjectCredentialAndTheNextLoginUsesIt() throws Exception {
        startFromAWalletHoldingThePidAlone();

        flow.navigateToLoginPage();
        flow.clickOid4vpIdpButton();
        Oid4vpLoginFlowHelper.WalletResponse walletResponse = flow.submitToWallet(flow.getSameDeviceWalletUrl());
        flow.waitForLoginCompletion(walletResponse);

        signInWithPassword();
        acceptTheCredentialOffer();
        flow.assertLoginSucceeded();

        Credential issued = issuedCredential();
        assertThat(issued.claims().get("sub"))
                .as("the issued credential carries a subject of its own, never the Keycloak user id")
                .isNotNull()
                .isNotEqualTo(userId());
        assertThat(issued.claims())
                .as("the credential says which presentation it was issued for")
                .containsKey(REFERENCE_BINDING_CLAIM);

        assertTheNextWalletLoginAsksForNothing();
    }

    /**
     * A user can lose the credential this Keycloak issued, or decline to present it, so the login
     * arrives without a subject a second time, this time for a user linked to this identity
     * provider.
     */
    @Test
    void aUserWhoLostTheIssuedCredentialSignsInWithAPasswordAndReceivesANewOne() throws Exception {
        startFromAWalletHoldingThePidAlone();

        firstPidOnlyLogin();
        String firstSubject = issuedCredential().claims().get("sub").toString();

        wallet().client().deleteCredentialsByType(EMPLOYEE_VCT);
        testApp().reset();
        flow.clearBrowserSession();

        firstPidOnlyLogin();

        assertThat(issuedCredential().claims().get("sub"))
                .as("every binding gets a random subject, and the link moves to the new one")
                .isNotEqualTo(firstSubject);

        testApp().reset();
        flow.clearBrowserSession();
        flow.navigateToLoginPage();
        flow.clickOid4vpIdpButton();
        flow.waitForLoginCompletion(flow.submitToWallet(flow.getSameDeviceWalletUrl()));

        assertThat(page.locator("input[name='password']").count())
                .as("the replacement credential identifies the user like the first one did")
                .isZero();
        flow.assertLoginSucceeded();
    }

    /**
     * The password page also lists the other identity providers. Signing in with one of them ends the
     * first broker login flow there, so the post broker login flow makes the offer.
     */
    @Test
    void aPidOnlyLoginThatSignsInWithAnotherIdentityProviderIssuesTheSubjectCredential() throws Exception {
        startFromAWalletHoldingThePidAlone();

        pidOnlyLoginThroughTheOtherIdentityProvider();
        assertThat(issuedCredential().claims().get("sub"))
                .as("the credential carries a subject of its own")
                .isNotNull()
                .isNotEqualTo(userId());

        assertTheNextWalletLoginAsksForNothing();
    }

    /**
     * The credential this Keycloak issues identifies an account on its own, so it must not sign in
     * next to the PID of somebody else. Without the reference credential binding, a wallet holding
     * the credentials of two people could do exactly that.
     */
    @Test
    void theIssuedCredentialDoesNotSignInNextToThePidOfSomebodyElse() throws Exception {
        startFromAWalletHoldingThePidAlone();

        firstPidOnlyLogin();
        assertThat(issuedCredential().claims())
                .as("the credential says which presentation it was issued for")
                .containsKey(REFERENCE_BINDING_CLAIM);

        wallet().client().deleteCredentialsByType(Oid4vpTestKeycloakSetup.SD_JWT_PID_VCT);
        wallet().client()
                .issueCredential(IssueRequest.pid(CredentialFormat.SD_JWT)
                        .claim(Oid4vpTestKeycloakSetup.PRINCIPAL_CLAIM, "987654321")
                        .claim("given_name", "Max")
                        .claim("family_name", "Andersson")
                        .claim("birthdate", "1979-03-04"));
        testApp().reset();
        flow.clearBrowserSession();

        flow.navigateToLoginPage();
        flow.clickOid4vpIdpButton();
        flow.waitForLoginCompletion(flow.submitToWallet(flow.getSameDeviceWalletUrl()));

        page.waitForSelector("input[name='password']");
        assertThat(page.locator("input[name='password']").count())
                .as("the credential was issued for another person's PID, so it identifies nobody here")
                .isPositive();
        assertThat(eventsOfType("PRESENTATION_REFUSED", 1))
                .anySatisfy(event -> assertThat(event.getDetails())
                        .containsEntry(Oid4vpEventDetails.REFUSAL, "CREDENTIAL_IGNORED")
                        .containsKey(Oid4vpEventDetails.STATE));
    }

    /**
     * The reference credential binding is keyed with a realm key of its own, so it does not depend on
     * the HMAC key that signs tokens, and disabling it invalidates every binding it computed.
     */
    @Test
    void theReferenceBindingUsesADedicatedRealmKey() throws Exception {
        startFromAWalletHoldingThePidAlone();
        firstPidOnlyLogin();

        KeysMetadataRepresentation.KeyMetadataRepresentation bindingKey =
                realm.admin().keys().getKeyMetadata().getKeys().stream()
                        .filter(key -> ReferenceBindingKeyProvider.ALGORITHM.equals(key.getAlgorithm()))
                        .findFirst()
                        .orElseThrow(() -> new AssertionError("the realm has no reference binding key"));
        ComponentRepresentation component =
                realm.admin().components().component(bindingKey.getProviderId()).toRepresentation();
        try {
            component.getConfig().putSingle("enabled", "false");
            realm.admin().components().component(component.getId()).update(component);
            testApp().reset();
            flow.clearBrowserSession();

            flow.navigateToLoginPage();
            flow.clickOid4vpIdpButton();
            flow.waitForLoginCompletion(flow.submitToWallet(flow.getSameDeviceWalletUrl()));

            page.waitForSelector("input[name='password']");
            assertThat(page.locator("input[name='password']").count())
                    .as("the key that computed the binding is disabled, so the credential identifies nobody")
                    .isPositive();
        } finally {
            realm.admin().components().component(component.getId()).remove();
        }
    }

    /**
     * Disabling the realm's HMAC key leaves the reference binding valid, because the binding uses a key
     * of its own.
     */
    @Test
    void disablingTheRealmHmacKeyKeepsTheReferenceBindingValid() throws Exception {
        startFromAWalletHoldingThePidAlone();
        firstPidOnlyLogin();

        List<String> hmacKeyProviders = realm.admin().keys().getKeyMetadata().getKeys().stream()
                .filter(key -> "HS512".equals(key.getAlgorithm()))
                .map(KeysMetadataRepresentation.KeyMetadataRepresentation::getProviderId)
                .toList();
        assertThat(hmacKeyProviders).as("the realm has an HMAC key").isNotEmpty();
        try {
            for (String providerId : hmacKeyProviders) {
                setKeyProviderEnabled(providerId, false);
            }
            testApp().reset();
            flow.clearBrowserSession();

            flow.navigateToLoginPage();
            flow.clickOid4vpIdpButton();
            flow.waitForLoginCompletion(flow.submitToWallet(flow.getSameDeviceWalletUrl()));

            flow.assertLoginSucceeded();
            assertThat(page.locator("input[name='password']").count())
                    .as("the binding key still verifies the binding, so no password is asked for")
                    .isZero();
        } finally {
            for (String providerId : hmacKeyProviders) {
                setKeyProviderEnabled(providerId, true);
            }
            realm.admin().keys().getKeyMetadata().getKeys().stream()
                    .filter(key -> "HS512".equals(key.getAlgorithm()))
                    .map(KeysMetadataRepresentation.KeyMetadataRepresentation::getProviderId)
                    .filter(providerId -> !hmacKeyProviders.contains(providerId))
                    .forEach(providerId ->
                            realm.admin().components().component(providerId).remove());
        }
    }

    private void setKeyProviderEnabled(String providerId, boolean enabled) {
        ComponentRepresentation component =
                realm.admin().components().component(providerId).toRepresentation();
        component.getConfig().putSingle("enabled", String.valueOf(enabled));
        realm.admin().components().component(providerId).update(component);
    }

    /**
     * The required action links a presentation without the subject credential to the signed in user,
     * as Keycloak does at the end of the first broker login flow.
     */
    @Test
    void theRequiredActionBindsAPidOnlyPresentationAndOffersTheSubjectCredential() throws Exception {
        startFromAWalletHoldingThePidAlone();
        Oid4vpTestKeycloakSetup.configurePresentationRequiredAction(
                realm.admin(),
                Map.of(
                        Oid4vpPresentationAuthenticatorFactory.IDENTITY_PROVIDER,
                        Oid4vpTestKeycloakSetup.IDP_ALIAS,
                        Oid4vpSubjectCredentialOffer.CREDENTIAL_CONFIGURATION_ID,
                        CREDENTIAL_CONFIGURATION_ID,
                        Oid4vpSubjectCredentialOffer.OFFER_CLIENT_ID,
                        VCI_CLIENT_ID));

        flow.navigateToLoginPage(Map.of("kc_action", Oid4vpPresentationRequiredAction.PROVIDER_ID));
        signInWithPassword();
        page.navigate(flow.submitToWallet(flow.getSameDeviceWalletUrl()).redirectUri());
        acceptTheCredentialOffer();
        flow.assertLoginSucceeded();

        assertTheNextWalletLoginAsksForNothing();
    }

    /**
     * Starts with no account and a wallet that does not hold the credential this Keycloak issues,
     * because a credential left over from an earlier test would be presented and identify nobody once
     * the account behind it is gone.
     */
    private void startFromAWalletHoldingThePidAlone() throws Exception {
        testApp().reset();
        flow.clearBrowserSession();
        deleteAllOid4vpUsers();
        wallet().client().deleteCredentialsByType(EMPLOYEE_VCT);

        configureIssuer();
        configureVerifier();
    }

    private void firstPidOnlyLogin() {
        flow.navigateToLoginPage();
        flow.clickOid4vpIdpButton();
        flow.waitForLoginCompletion(flow.submitToWallet(flow.getSameDeviceWalletUrl()));
        signInWithPassword();
        acceptTheCredentialOffer();
        flow.assertLoginSucceeded();
    }

    private void pidOnlyLoginThroughTheOtherIdentityProvider() {
        flow.navigateToLoginPage();
        flow.clickOid4vpIdpButton();
        flow.waitForLoginCompletion(flow.submitToWallet(flow.getSameDeviceWalletUrl()));

        page.waitForSelector("input[name='password']");
        page.locator("a#social-" + OTHER_IDP_ALIAS).click();
        page.waitForSelector("input[name='password']");
        page.locator("input[name='username']").fill(OtherIdentityProviderRealmConfig.USERNAME);
        page.locator("input[name='password']").fill(OtherIdentityProviderRealmConfig.PASSWORD);
        page.locator("input[type='submit'], button[type='submit']").first().click();
        page.waitForLoadState();

        acceptTheCredentialOffer();
        flow.assertLoginSucceeded();
    }

    private void assertTheNextWalletLoginAsksForNothing() {
        testApp().reset();
        flow.clearBrowserSession();
        flow.navigateToLoginPage();
        flow.clickOid4vpIdpButton();
        flow.waitForLoginCompletion(flow.submitToWallet(flow.getSameDeviceWalletUrl()));

        assertThat(page.locator("input[name='password']").count())
                .as("the issued credential identifies the user, so no password is asked for")
                .isZero();
        assertThat(page.locator("#credential-offer-uri-link").count())
                .as("a login with the issued credential offers nothing")
                .isZero();
        flow.assertLoginSucceeded();
    }

    private Credential issuedCredential() {
        return wallet().client().getCredentials().stream()
                .filter(credential -> EMPLOYEE_VCT.equals(credential.type()))
                .findFirst()
                .orElseThrow(
                        () -> new AssertionError("the wallet did not receive the credential this Keycloak issued"));
    }

    private String userId() {
        return realm.admin().users().searchByUsername(USERNAME, true).stream()
                .findFirst()
                .orElseThrow()
                .getId();
    }

    private void signInWithPassword() {
        page.waitForSelector("input[name='password']");
        page.locator("input[name='username']").fill(USERNAME);
        page.locator("input[name='password']").fill(PASSWORD);
        page.locator("input[type='submit'], button[type='submit']").first().click();
        page.waitForLoadState();
    }

    private void acceptTheCredentialOffer() {
        page.waitForSelector("#credential-offer-uri-link");
        String offerUri = page.locator("#credential-offer-uri-link").getAttribute("href");
        assertThat(offerUri)
                .as("the required action offers the subject credential")
                .isNotBlank();

        wallet().client().acceptCredentialOffer(offerUri);

        page.locator("#continue-vc-offer").click();
        page.waitForLoadState();
        assertThat(page.locator("#credential-offer-uri-link").count())
                .as("one offer, even when both broker login flows run the authenticator")
                .isZero();
    }

    private void configureIssuer() throws Exception {
        enableVerifiableCredentials();
        addIssuerSigningKey();
        addCredentialScope();
        addVciClient();
        addUser();
        addOtherIdentityProvider();
        linkTheOtherIdentityProvider();
    }

    // The OID4VC protocol is refused for a realm that does not have verifiable credentials enabled.
    private void enableVerifiableCredentials() {
        RealmRepresentation realmRepresentation = realm.admin().toRepresentation();
        if (Boolean.TRUE.equals(realmRepresentation.isVerifiableCredentialsEnabled())) {
            return;
        }
        realmRepresentation.setVerifiableCredentialsEnabled(true);
        realm.admin().update(realmRepresentation);
    }

    /**
     * Keycloak refuses to issue an SD-JWT credential with a self-signed signing certificate, so the
     * realm needs a key whose certificate a certificate authority issued.
     */
    private void addIssuerSigningKey() throws Exception {
        if (!realm.admin()
                .components()
                .query(realm.getId(), "org.keycloak.keys.KeyProvider", KEY_PROVIDER_NAME)
                .isEmpty()) {
            return;
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair certificateAuthority = generator.generateKeyPair();
        KeyPair signingKey = generator.generateKeyPair();
        X509Certificate authorityCertificate = selfSignedAuthority(certificateAuthority);
        X509Certificate signingCertificate = issuedLeaf(signingKey, certificateAuthority, authorityCertificate);

        ComponentRepresentation component = new ComponentRepresentation();
        component.setName(KEY_PROVIDER_NAME);
        component.setProviderId("rsa");
        component.setProviderType("org.keycloak.keys.KeyProvider");
        component.setParentId(realm.getId());
        component.setConfig(new MultivaluedHashMap<>(Map.of(
                "privateKey",
                        List.of(TestCertificates.toPem(
                                "PRIVATE KEY", signingKey.getPrivate().getEncoded())),
                "certificate", List.of(TestCertificates.toPem("CERTIFICATE", signingCertificate.getEncoded())),
                "active", List.of("true"),
                "enabled", List.of("true"),
                "priority", List.of("200"),
                "algorithm", List.of("RS256"),
                "keyUse", List.of("SIG"))));
        realm.admin().components().add(component).close();
    }

    private void addCredentialScope() {
        if (realm.admin().clientScopes().findAll().stream()
                .anyMatch(scope -> CREDENTIAL_SCOPE.equals(scope.getName()))) {
            return;
        }
        ProtocolMapperRepresentation subjectId = new ProtocolMapperRepresentation();
        subjectId.setName("employee-subject-id");
        subjectId.setProtocol("oid4vc");
        subjectId.setProtocolMapper("oid4vp-bound-subject-mapper");
        subjectId.setConfig(Map.of("claim.name", "sub", "referenceBindingClaim", REFERENCE_BINDING_CLAIM));

        ClientScopeRepresentation scope = new ClientScopeRepresentation();
        scope.setName(CREDENTIAL_SCOPE);
        scope.setProtocol("oid4vc");
        Map<String, String> attributes = new LinkedHashMap<>();
        attributes.put("vc.credential_configuration_id", CREDENTIAL_CONFIGURATION_ID);
        attributes.put("vc.credential_identifier", CREDENTIAL_CONFIGURATION_ID);
        attributes.put("vc.verifiable_credential_type", EMPLOYEE_VCT);
        attributes.put("vc.format", "dc+sd-jwt");
        attributes.put("vc.credential_signing_alg", "RS256");
        attributes.put("vc.include_in_metadata", "true");
        // The wallet proves possession of its key, so the credential it receives is bound to that key
        // and can be presented with a key binding JWT.
        attributes.put("vc.cryptographic_binding_methods_supported", "jwk");
        attributes.put("vc.binding_required", "true");
        attributes.put("vc.binding_required_proof_types", "jwt");
        // The verifier reads the reference credential binding of every presented credential, so it
        // must not be hidden behind selective disclosure. This setting replaces the default list,
        // which is why the claims Keycloak keeps visible by default are repeated here.
        attributes.put(
                "vc.credential_build_config.sd_jwt.visible_claims", "id,iat,nbf,exp,jti," + REFERENCE_BINDING_CLAIM);
        attributes.put("vc.expiry_in_seconds", "31536000");
        attributes.put("include.in.token.scope", "true");
        scope.setAttributes(attributes);
        assertCreated("credential scope", realm.admin().clientScopes().create(scope));
        String scopeId = realm.admin().clientScopes().findAll().stream()
                .filter(created -> CREDENTIAL_SCOPE.equals(created.getName()))
                .findFirst()
                .orElseThrow()
                .getId();
        assertCreated(
                "subject id mapper",
                realm.admin().clientScopes().get(scopeId).getProtocolMappers().createMapper(subjectId));
    }

    private void addVciClient() {
        if (realm.admin().clients().findByClientId(VCI_CLIENT_ID).stream()
                .findAny()
                .isPresent()) {
            return;
        }
        ClientRepresentation client = new ClientRepresentation();
        client.setClientId(VCI_CLIENT_ID);
        client.setEnabled(true);
        client.setPublicClient(true);
        client.setProtocol("openid-connect");
        client.setRedirectUris(List.of("*"));
        client.setAttributes(Map.of("oid4vci.enabled", "true"));
        client.setOptionalClientScopes(List.of(CREDENTIAL_SCOPE));
        assertCreated("vci client", realm.admin().clients().create(client));
    }

    private void addUser() {
        if (!realm.admin().users().searchByUsername(USERNAME, true).isEmpty()) {
            return;
        }
        CredentialRepresentation password = new CredentialRepresentation();
        password.setType(CredentialRepresentation.PASSWORD);
        password.setValue(PASSWORD);
        password.setTemporary(false);

        UserRepresentation user = new UserRepresentation();
        user.setUsername(USERNAME);
        user.setEnabled(true);
        user.setEmail(USERNAME + "@example.com");
        user.setEmailVerified(true);
        user.setFirstName("Wallet");
        user.setLastName("User");
        user.setCredentials(List.of(password));
        assertCreated("user", realm.admin().users().create(user));
    }

    private void addOtherIdentityProvider() {
        if (realm.admin().identityProviders().findAll().stream()
                .anyMatch(idp -> OTHER_IDP_ALIAS.equals(idp.getAlias()))) {
            return;
        }
        String realmUrl = keycloakUrls.getBase() + "/realms/" + OtherIdentityProviderRealmConfig.REALM;
        IdentityProviderRepresentation otherProvider = new IdentityProviderRepresentation();
        otherProvider.setAlias(OTHER_IDP_ALIAS);
        otherProvider.setDisplayName("Other Provider");
        otherProvider.setProviderId("oidc");
        otherProvider.setEnabled(true);
        otherProvider.setConfig(Map.of(
                "clientId",
                OtherIdentityProviderRealmConfig.CLIENT_ID,
                "clientSecret",
                OtherIdentityProviderRealmConfig.CLIENT_SECRET,
                "clientAuthMethod",
                "client_secret_post",
                "authorizationUrl",
                realmUrl + "/protocol/openid-connect/auth",
                "tokenUrl",
                realmUrl + "/protocol/openid-connect/token",
                "issuer",
                realmUrl,
                "validateSignature",
                "false",
                "disableUserInfo",
                "true",
                "defaultScope",
                "openid",
                "syncMode",
                "IMPORT"));
        assertCreated(
                "other identity provider", realm.admin().identityProviders().create(otherProvider));
    }

    private void linkTheOtherIdentityProvider() {
        UserResource user = realm.admin().users().get(userId());
        if (user.getFederatedIdentity().stream().anyMatch(link -> OTHER_IDP_ALIAS.equals(link.getIdentityProvider()))) {
            return;
        }
        FederatedIdentityRepresentation link = new FederatedIdentityRepresentation();
        link.setIdentityProvider(OTHER_IDP_ALIAS);
        link.setUserId(OtherIdentityProviderRealmConfig.USER_ID);
        link.setUserName(OtherIdentityProviderRealmConfig.USERNAME);
        assertCreated("link to the other identity provider", user.addFederatedIdentity(OTHER_IDP_ALIAS, link));
    }

    private void configureVerifier() {
        addBrokerLoginFlows();
        addRealmIssuerTrustProvider();

        List<IdentityProviderMapperRepresentation> mappers = new ArrayList<>(Oid4vpTestKeycloakSetup.sdJwtPidMappers());
        IdentityProviderMapperRepresentation employeeSubject = Oid4vpTestKeycloakSetup.sdJwtSessionMapper(
                "employee-subject", EMPLOYEE_VCT, "sub", "employeeSubject", null);
        employeeSubject.getConfig().put("credential.id", EMPLOYEE_CREDENTIAL_ID);
        mappers.add(employeeSubject);
        replaceDcqlMappers(mappers);

        setTrustIdpConfig(Map.of(
                EtsiTrustListIdentityProviderConfig.SERVED_CREDENTIAL_TYPES, Oid4vpTestKeycloakSetup.SD_JWT_PID_VCT));

        setIdpConfig(Map.of(
                Oid4vpIdentityProviderConfig.CREDENTIAL_SETS,
                "[{\"options\": [[\"" + Oid4vpTestKeycloakSetup.SD_JWT_PID_CREDENTIAL_ID + "\", \""
                        + EMPLOYEE_CREDENTIAL_ID + "\"], [\""
                        + Oid4vpTestKeycloakSetup.SD_JWT_PID_CREDENTIAL_ID + "\"]]}]",
                Oid4vpIdentityProviderConfig.PRINCIPAL_ATTRIBUTES,
                EMPLOYEE_CREDENTIAL_ID + ":sub",
                Oid4vpIdentityProviderConfig.ALLOW_MISSING_SUBJECT_CREDENTIAL,
                "true",
                Oid4vpIdentityProviderConfig.REFERENCE_BINDING_CLAIM,
                REFERENCE_BINDING_CLAIM,
                Oid4vpIdentityProviderConfig.TRUST_MATERIAL_IDPS,
                Oid4vpTestKeycloakSetup.TRUST_IDP_ALIAS + "," + REALM_ISSUER_TRUST_ALIAS));

        realm.updateIdentityProvider(Oid4vpTestKeycloakSetup.IDP_ALIAS, idp -> {
            idp.setFirstBrokerLoginFlowAlias(FIRST_BROKER_LOGIN_FLOW);
            idp.setPostBrokerLoginFlowAlias(POST_BROKER_LOGIN_FLOW);
        });
    }

    /**
     * The PID matches no account and the default flow would create a user. The first broker login
     * flow asks the user to sign in and offers the subject credential. The post broker login flow
     * offers it when the user signs in with another identity provider instead.
     */
    private void addBrokerLoginFlows() {
        if (addFlow(FIRST_BROKER_LOGIN_FLOW)) {
            addExecution(FIRST_BROKER_LOGIN_FLOW, "idp-username-password-form", 10);
            configureSubjectBinding(addExecution(FIRST_BROKER_LOGIN_FLOW, "oid4vp-subject-binding", 20));
        }
        if (addFlow(POST_BROKER_LOGIN_FLOW)) {
            configureSubjectBinding(addExecution(POST_BROKER_LOGIN_FLOW, "oid4vp-subject-binding", 10));
        }
    }

    private boolean addFlow(String alias) {
        boolean exists = realm.admin().flows().getFlows().stream().anyMatch(flow -> alias.equals(flow.getAlias()));
        if (exists) {
            return false;
        }
        AuthenticationFlowRepresentation loginFlow = new AuthenticationFlowRepresentation();
        loginFlow.setAlias(alias);
        loginFlow.setProviderId("basic-flow");
        loginFlow.setTopLevel(true);
        loginFlow.setBuiltIn(false);
        assertCreated("flow " + alias, realm.admin().flows().createFlow(loginFlow));
        return true;
    }

    private void configureSubjectBinding(String executionId) {
        AuthenticatorConfigRepresentation config = new AuthenticatorConfigRepresentation();
        config.setAlias("oid4vp-subject-binding-config-" + executionId);
        config.setConfig(Map.of(
                Oid4vpSubjectCredentialOffer.CREDENTIAL_CONFIGURATION_ID,
                CREDENTIAL_CONFIGURATION_ID,
                Oid4vpSubjectCredentialOffer.OFFER_CLIENT_ID,
                VCI_CLIENT_ID));
        assertCreated("subject binding config", realm.admin().flows().newExecutionConfig(executionId, config));
    }

    private String addExecution(String flowAlias, String provider, int priority) {
        AuthenticationExecutionRepresentation execution = new AuthenticationExecutionRepresentation();
        execution.setParentFlow(realm.admin().flows().getFlows().stream()
                .filter(flow -> flowAlias.equals(flow.getAlias()))
                .findFirst()
                .orElseThrow()
                .getId());
        execution.setAuthenticator(provider);
        execution.setRequirement("REQUIRED");
        execution.setPriority(priority);
        execution.setAutheticatorFlow(false);
        assertCreated("execution " + provider, realm.admin().flows().addExecution(execution));
        return realm.admin().flows().getExecutions(flowAlias).stream()
                .filter(created -> provider.equals(created.getProviderId()))
                .findFirst()
                .orElseThrow()
                .getId();
    }

    private void addRealmIssuerTrustProvider() {
        boolean exists = realm.admin().identityProviders().findAll().stream()
                .anyMatch(idp -> REALM_ISSUER_TRUST_ALIAS.equals(idp.getAlias()));
        if (exists) {
            return;
        }
        IdentityProviderRepresentation trustIdp = new IdentityProviderRepresentation();
        trustIdp.setAlias(REALM_ISSUER_TRUST_ALIAS);
        trustIdp.setDisplayName("Keycloak Realm Issuer");
        trustIdp.setProviderId("keycloak-realm-issuer");
        trustIdp.setEnabled(true);
        trustIdp.setConfig(Map.of(KeycloakRealmIssuerIdentityProviderConfig.SERVED_CREDENTIAL_TYPES, EMPLOYEE_VCT));
        assertCreated(
                "realm issuer trust provider", realm.admin().identityProviders().create(trustIdp));
    }

    // A bare status code does not say what was refused, so the failure message carries the response body.
    private static void assertCreated(String what, Response response) {
        try (response) {
            String body = response.hasEntity() ? response.readEntity(String.class) : "";
            assertThat(response.getStatus())
                    .as("creating the %s failed: %s", what, body)
                    .isLessThan(400);
        }
    }

    private static X509Certificate selfSignedAuthority(KeyPair authority) throws Exception {
        X500Principal subject = new X500Principal("CN=Issuer Test CA");
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                subject,
                BigInteger.valueOf(1),
                Date.from(now.minus(1, ChronoUnit.HOURS)),
                Date.from(now.plus(365, ChronoUnit.DAYS)),
                subject,
                authority.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        return new JcaX509CertificateConverter()
                .getCertificate(
                        builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(authority.getPrivate())));
    }

    private static X509Certificate issuedLeaf(KeyPair leaf, KeyPair authority, X509Certificate authorityCertificate)
            throws Exception {
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                authorityCertificate.getSubjectX500Principal(),
                BigInteger.valueOf(UUID.randomUUID().getMostSignificantBits() & Long.MAX_VALUE),
                Date.from(now.minus(1, ChronoUnit.HOURS)),
                Date.from(now.plus(365, ChronoUnit.DAYS)),
                new X500Principal("CN=OID4VP Issuer"),
                leaf.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        return new JcaX509CertificateConverter()
                .getCertificate(
                        builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(authority.getPrivate())));
    }
}
