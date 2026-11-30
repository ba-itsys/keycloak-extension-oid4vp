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

import org.keycloak.testframework.realm.ClientBuilder;
import org.keycloak.testframework.realm.RealmBuilder;
import org.keycloak.testframework.realm.RealmConfig;
import org.keycloak.testframework.realm.UserBuilder;

// Configures a second realm that acts as another identity provider of the wallet realm.
public class OtherIdentityProviderRealmConfig implements RealmConfig {

    public static final String REALM = "other-provider";
    public static final String CLIENT_ID = "wallet-demo-broker";
    public static final String CLIENT_SECRET = "wallet-demo-broker-secret";
    public static final String USER_ID = "5b1f3c2e-8d4a-4e6b-9c7d-2a1e0f3b4c5d";
    public static final String USERNAME = "other-provider-user";
    public static final String PASSWORD = "other-provider-password";

    @Override
    public RealmBuilder configure(RealmBuilder realm) {
        return realm.name(REALM)
                .clients(ClientBuilder.create(CLIENT_ID)
                        .secret(CLIENT_SECRET)
                        .protocol("openid-connect")
                        .redirectUris("*"))
                .users(UserBuilder.create(USERNAME)
                        .id(USER_ID)
                        .enabled(true)
                        .email(USERNAME + "@example.com")
                        .emailVerified(true)
                        .name("Other", "Provider")
                        .password(PASSWORD));
    }
}
