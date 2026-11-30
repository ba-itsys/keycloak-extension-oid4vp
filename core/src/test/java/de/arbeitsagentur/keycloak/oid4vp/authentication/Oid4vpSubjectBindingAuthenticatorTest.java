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

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.idm.oid4vc.VerifiableCredentialOfferActionConfig;

class Oid4vpSubjectBindingAuthenticatorTest {

    @Test
    void offersTheConfiguredCredentialAsTheConfiguredClient() {
        VerifiableCredentialOfferActionConfig offer =
                Oid4vpSubjectCredentialOffer.offerFor("employee-credential", "wallet-vci");

        assertThat(offer.getCredentialConfigurationId()).isEqualTo("employee-credential");
        assertThat(offer.getClientId()).isEqualTo("wallet-vci");
        assertThat(offer.getPreAuthorized())
                .as("the user is authenticated in this login, so the wallet redeems the offer without signing in")
                .isTrue();
    }

    @Test
    void leavesTheOfferClientUnsetWhenNoneIsConfigured() {
        VerifiableCredentialOfferActionConfig offer =
                Oid4vpSubjectCredentialOffer.offerFor("employee-credential", "  ");

        assertThat(offer.getClientId()).isNull();
    }

    @Test
    void isRegisteredUnderTheIdThatFlowsReferenceAndRunsOnlyAfterAuthentication() {
        Oid4vpSubjectBindingAuthenticator authenticator = new Oid4vpSubjectBindingAuthenticator();

        assertThat(authenticator.getId()).isEqualTo("oid4vp-subject-binding");
        assertThat(authenticator.requiresUser())
                .as("the offer goes to the signed in user")
                .isTrue();
        assertThat(authenticator.isConfigurable()).isTrue();
        assertThat(authenticator.getRequirementChoices())
                .containsExactly(
                        AuthenticationExecutionModel.Requirement.REQUIRED,
                        AuthenticationExecutionModel.Requirement.DISABLED);
    }

    @Test
    void declaresTheOfferSettings() {
        List<ProviderConfigProperty> properties = new Oid4vpSubjectBindingAuthenticator().getConfigProperties();

        assertThat(properties)
                .as("the entitlement carries the subject to the issuance, so it is not configurable")
                .extracting(ProviderConfigProperty::getName)
                .containsExactly(
                        Oid4vpSubjectCredentialOffer.CREDENTIAL_CONFIGURATION_ID,
                        Oid4vpSubjectCredentialOffer.OFFER_CLIENT_ID);
    }
}
