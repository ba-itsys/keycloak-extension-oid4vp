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

import de.arbeitsagentur.keycloak.oid4vp.event.Oid4vpEventService;
import de.arbeitsagentur.keycloak.oid4vp.event.PresentationRefusedEvent;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import java.util.Map;
import java.util.Optional;
import org.keycloak.authentication.AuthenticationProcessor;
import org.keycloak.authentication.InitiatedActionSupport;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.events.Details;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RequiredActionConfigModel;
import org.keycloak.services.resources.LoginActionsService;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Asks an authenticated user for an OID4VP presentation with the identity provider named in the
 * required action configuration, also as application initiated action
 * ({@code kc_action=oid4vp-presentation}), and links its identity to the user. Subclasses decide in
 * {@link #verify} whether a verified presentation completes the action.
 */
public class Oid4vpPresentationRequiredAction implements RequiredActionProvider {

    public static final String PROVIDER_ID = "oid4vp-presentation";

    @Override
    public InitiatedActionSupport initiatedActionSupport() {
        return InitiatedActionSupport.SUPPORTED;
    }

    @Override
    public void evaluateTriggers(RequiredActionContext context) {}

    @Override
    public void requiredActionChallenge(RequiredActionContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        String execution = context.getAction();
        Optional<String> failure = Oid4vpPresentationSession.failure(authSession, execution);
        if (failure.isPresent()) {
            Oid4vpPresentationSession.clear(authSession);
            refused(context, failure.get(), true);
            return;
        }
        Optional<Oid4vpPresentation> presentation = Oid4vpPresentationSession.result(authSession)
                .filter(result -> result.execution().equals(execution));
        if (presentation.isEmpty()) {
            context.challenge(Oid4vpPresentationSession.start(
                    context.getSession(), authSession, identityProviderAlias(context), execution, returnUrl(context)));
            return;
        }
        String alias = presentation.get().identityProviderAlias();
        Optional<String> refusal = verify(context, presentation.get());
        if (refusal.isEmpty()) {
            refusal = link(context, presentation.get());
        }
        if (refusal.isPresent()) {
            Oid4vpPresentationSession.clear(authSession);
            context.getEvent().clone().detail(Details.IDENTITY_PROVIDER, alias).error(refusal.get());
            Oid4vpEventService.fire(
                    context.getSession(),
                    new PresentationRefusedEvent(
                            context.getRealm().getId(),
                            alias,
                            authSession.getClient().getClientId(),
                            context.getUser().getId(),
                            null,
                            PresentationRefusedEvent.Refusal.USER_MISMATCH,
                            refusal.get()));
            refused(context, refusal.get(), false);
            return;
        }
        context.getEvent().detail(Details.IDENTITY_PROVIDER, alias);
        context.success();
    }

    @Override
    public void processAction(RequiredActionContext context) {
        requiredActionChallenge(context);
    }

    /**
     * Ends the action after the presentation failed or was refused. {@code failure} is true when no
     * verified presentation came back, for example because the user cancelled in the wallet or the
     * verification failed; it is false when {@link #verify} or {@link #link} refused a verified
     * presentation, for example with {@code oid4vpPresentationOtherUser} for an identity linked to
     * another user. The presentation is already cleared from the authentication session. A failure was
     * reported as {@code PresentationFailedEvent}, a refusal as Keycloak event error and as {@code
     * PresentationRefusedEvent}.
     *
     * <p>Shows Keycloak's error page with the message key. A subclass can instead render its own form
     * with {@code context.form()}: a form posted back to the action starts a new presentation. In an
     * application initiated action that the client does not enforce, a form field {@code cancel-aia}
     * makes Keycloak end the action and return {@code kc_action_status=cancelled} to the client. A
     * subclass calls this method for the cases it leaves to the default.
     */
    protected void refused(RequiredActionContext context, String messageKey, boolean failure) {
        context.challenge(errorPage(context, messageKey));
    }

    // Decides whether the presentation completes the action. Returns the message key of a refusal, or empty.
    protected Optional<String> verify(RequiredActionContext context, Oid4vpPresentation presentation) {
        return Optional.empty();
    }

    // Links the presentation to the user, who is authenticated at this point. Returns the message key of a refusal, or
    // empty.
    protected Optional<String> link(RequiredActionContext context, Oid4vpPresentation presentation) {
        return identityLinks(context.getSession(), context.getRealm())
                .bind(context.getUser(), presentation, context.getAuthenticationSession(), config(context));
    }

    protected Oid4vpIdentityLinks identityLinks(KeycloakSession session, RealmModel realm) {
        return new Oid4vpIdentityLinks(session, realm);
    }

    protected String identityProviderAlias(RequiredActionContext context) {
        return Oid4vpPresentationAuthenticatorFactory.identityProviderAlias(config(context));
    }

    private static Map<String, String> config(RequiredActionContext context) {
        RequiredActionConfigModel config = context.getConfig();
        return config == null ? Map.of() : config.getConfig();
    }

    // Builds the GET URL that resumes this required action without a session code, as Keycloak's broker does.
    protected URI returnUrl(RequiredActionContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        return LoginActionsService.loginActionsBaseUrl(context.getUriInfo())
                .path(LoginActionsService.REQUIRED_ACTION)
                .queryParam(Constants.EXECUTION, context.getAction())
                .queryParam(Constants.CLIENT_ID, authSession.getClient().getClientId())
                .queryParam(Constants.TAB_ID, authSession.getTabId())
                .queryParam(
                        Constants.CLIENT_DATA, AuthenticationProcessor.getClientData(context.getSession(), authSession))
                .build(context.getRealm().getName());
    }

    private static Response errorPage(RequiredActionContext context, String messageKey) {
        return context.form().setError(messageKey).createErrorPage(Response.Status.FORBIDDEN);
    }

    @Override
    public void close() {}
}
