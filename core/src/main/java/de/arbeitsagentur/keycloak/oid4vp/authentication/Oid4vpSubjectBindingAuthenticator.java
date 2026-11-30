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
package de.arbeitsagentur.keycloak.oid4vp.authentication;

import de.arbeitsagentur.keycloak.oid4vp.util.Oid4vpMapperUtils;
import java.util.List;
import java.util.Map;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.authentication.authenticators.broker.AbstractIdpAuthenticator;
import org.keycloak.authentication.authenticators.broker.util.PostBrokerLoginConstants;
import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.services.resources.LoginActionsService;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.utils.StringUtil;

/**
 * Offers the subject credential after an OID4VP login that carried none.
 *
 * <p>A presentation without the subject credential identifies nobody, so the verifier continues the
 * login with a random subject and the user signs in another way. Keycloak links that subject to the
 * user, and this authenticator entitles the user to a credential with the same subject. The next
 * presentation of that credential reaches the same account. The random subject tells no verifier
 * anything about the user.
 *
 * <p>It belongs in two flows of the identity provider. In the first broker login flow it runs after
 * the step that authenticates the user and also removes the link of a lost credential. A user who
 * signs in with another identity provider on the password page skips the rest of that flow, and the
 * post broker login flow offers the credential to them. After a password sign-in both run, and the
 * user gets one offer. Logins that carry a subject credential pass through, and so do brokered
 * logins of other identity providers.
 */
public class Oid4vpSubjectBindingAuthenticator implements Authenticator, AuthenticatorFactory {

    public static final String PROVIDER_ID = "oid4vp-subject-binding";

    private static final Logger LOG = Logger.getLogger(Oid4vpSubjectBindingAuthenticator.class);

    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
        AuthenticationExecutionModel.Requirement.REQUIRED, AuthenticationExecutionModel.Requirement.DISABLED
    };

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        boolean postBrokerLogin = LoginActionsService.POST_BROKER_LOGIN_PATH.equals(context.getFlowPath());
        SerializedBrokeredIdentityContext brokeredContext =
                SerializedBrokeredIdentityContext.readFromAuthenticationSession(
                        authSession,
                        postBrokerLogin
                                ? PostBrokerLoginConstants.PBL_BROKERED_IDENTITY_CONTEXT
                                : AbstractIdpAuthenticator.BROKERED_CONTEXT_NOTE);
        UserModel user = context.getUser();
        // Checks the serialized form first, because deserializing runs the marshaller of the provider that
        // brokered the login and fails when that provider is disabled.
        if (brokeredContext == null
                || user == null
                || !brokeredContext.getContextData().containsKey(Oid4vpMapperUtils.CONTEXT_GENERATED_SUBJECT_KEY)) {
            context.success();
            return;
        }
        if (!postBrokerLogin) {
            clearExistingLink(context, user, brokeredContext.getIdentityProviderId());
        }
        BrokeredIdentityContext login = brokeredContext.deserialize(context.getSession(), authSession);
        String subject = (String) login.getContextData().get(Oid4vpMapperUtils.CONTEXT_GENERATED_SUBJECT_KEY);
        LOG.debugf(
                "OID4VP subject binding: offering the subject credential to user '%s', identity provider '%s'",
                user.getId(), brokeredContext.getIdentityProviderId());

        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        Oid4vpSubjectCredentialOffer.offer(
                context.getSession(),
                context.getRealm(),
                authSession,
                user,
                Oid4vpMapperUtils.presentedCredentials(login),
                subject,
                config == null ? Map.of() : config.getConfig());
        context.success();
    }

    /**
     * Removes the link this identity provider already has to the user, so that the first broker login
     * flow can store the new one. A user who lost the issued credential arrives here a second time, and
     * Keycloak fails that flow with "already linked" for a user it has linked. The credential issued
     * next carries the new subject, and the old credential stops identifying the user.
     */
    private static void clearExistingLink(AuthenticationFlowContext context, UserModel user, String identityProvider) {
        if (StringUtil.isBlank(identityProvider)) {
            return;
        }
        if (context.getSession().users().removeFederatedIdentity(context.getRealm(), user, identityProvider)) {
            LOG.debugf(
                    "OID4VP subject binding: replacing the existing link of user '%s' to identity provider '%s'",
                    user.getId(), identityProvider);
        }
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        context.success();
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}

    @Override
    public Authenticator create(KeycloakSession session) {
        return this;
    }

    @Override
    public void init(org.keycloak.Config.Scope config) {}

    @Override
    public void postInit(KeycloakSessionFactory factory) {}

    @Override
    public void close() {}

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "OID4VP Subject Binding";
    }

    @Override
    public String getReferenceCategory() {
        return null;
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public String getHelpText() {
        return "Offers the subject credential after an OID4VP login that carried none, so the user's next "
                + "presentation identifies them. Add it to the first broker login flow after the step that "
                + "authenticates the user, and to the post broker login flow.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return Oid4vpSubjectCredentialOffer.CONFIG_PROPERTIES;
    }
}
