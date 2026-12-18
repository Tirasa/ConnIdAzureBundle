/**
 * Copyright © 2018 ConnId (connid-dev@googlegroups.com)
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
package net.tirasa.connid.bundles.azure;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.microsoft.graph.models.AssignedLicense;
import com.microsoft.graph.models.AssignedPlan;
import com.microsoft.graph.models.Group;
import com.microsoft.graph.models.LicenseUnitsDetail;
import com.microsoft.graph.models.PasswordProfile;
import com.microsoft.graph.models.ProvisionedPlan;
import com.microsoft.graph.models.ServicePlanInfo;
import com.microsoft.graph.models.SubscribedSku;
import com.microsoft.graph.models.User;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import net.tirasa.connid.bundles.azure.utils.AzureAttributes;
import org.identityconnectors.common.security.GuardedString;
import org.identityconnectors.framework.common.objects.Attribute;
import org.identityconnectors.framework.common.objects.ConnectorObject;
import org.identityconnectors.framework.common.objects.OperationalAttributes;
import org.junit.jupiter.api.Test;

class AzureConnectorAttributesTests {

    private static Object singleValue(final ConnectorObject object, final String attributeName) {
        List<Object> attributeValues = values(object, attributeName);
        assertEquals(1, attributeValues.size(), "Attribute " + attributeName);
        return attributeValues.get(0);
    }

    private static List<Object> values(final ConnectorObject object, final String attributeName) {
        Attribute attribute = object.getAttributeByName(attributeName);
        assertNotNull(attribute, "Missing attribute " + attributeName);
        assertNotNull(attribute.getValue(), "Missing values for attribute " + attributeName);
        return attribute.getValue();
    }

    private final AzureConnector connector = new AzureConnector();

    @Test
    void extractsUserAttributes() {
        UUID licenseId = UUID.randomUUID();
        UUID planId = UUID.randomUUID();

        PasswordProfile passwordProfile = new PasswordProfile();
        passwordProfile.setPassword("Secret123");
        AssignedLicense assignedLicense = new AssignedLicense();
        assignedLicense.setSkuId(licenseId);
        AssignedPlan assignedPlan = new AssignedPlan();
        assignedPlan.setServicePlanId(planId);
        ProvisionedPlan provisionedPlan = new ProvisionedPlan();
        provisionedPlan.setService("Exchange");

        User user = new User();
        user.setId("user-id");
        user.setUserPrincipalName("user@example.com");
        user.setDisplayName("John Doe");
        user.setAccountEnabled(true);
        user.setSurname("Doe");
        user.setMail("user@example.com");
        user.setDepartment("Engineering");
        user.setGivenName("John");
        user.setBusinessPhones(List.of("+1-555-0101", "+1-555-0102"));
        user.setProxyAddresses(List.of("SMTP:user@example.com", "smtp:alias@example.com"));
        user.setOtherMails(List.of("other1@example.com", "other2@example.com"));
        user.setShowInAddressList(false);
        user.setPasswordProfile(passwordProfile);
        user.setAssignedLicenses(List.of(assignedLicense));
        user.setAssignedPlans(List.of(assignedPlan));
        user.setProvisionedPlans(List.of(provisionedPlan));

        Set<String> attributesToGet = new HashSet<>(Arrays.asList(
                "displayName", "surname", "mail", "department", "givenName",
                OperationalAttributes.ENABLE_NAME,
                "businessPhones", "proxyAddresses", "otherMails", "showInAddressList",
                "passwordProfile", "assignedLicenses", "assignedPlans", "provisionedPlans", "city"));

        ConnectorObject result = connector.fromUser(user, attributesToGet);

        assertEquals("John Doe", singleValue(result, "displayName"));
        assertEquals("Doe", singleValue(result, "surname"));
        assertEquals("user@example.com", singleValue(result, "mail"));
        assertEquals("Engineering", singleValue(result, "department"));
        assertEquals("John", singleValue(result, "givenName"));
        assertEquals(true, singleValue(result, OperationalAttributes.ENABLE_NAME));
        assertNull(result.getAttributeByName(AzureAttributes.USER_ACCOUNT_ENABLED));
        assertEquals(false, singleValue(result, "showInAddressList"));
        assertEquals(List.of("+1-555-0101", "+1-555-0102"), values(result, "businessPhones"));
        assertEquals(List.of("SMTP:user@example.com", "smtp:alias@example.com"),
                values(result, "proxyAddresses"));
        assertEquals(List.of("other1@example.com", "other2@example.com"), values(result, "otherMails"));
        assertEquals(List.of(licenseId.toString()), values(result, "assignedLicenses"));
        assertEquals(List.of(planId.toString()), values(result, "assignedPlans"));
        assertEquals(List.of("Exchange"), values(result, "provisionedPlans"));
        assertTrue(singleValue(result, "passwordProfile") instanceof GuardedString);
        assertNull(result.getAttributeByName("city"));
    }

    @Test
    void extractsGroupAttributes() {
        Group group = new Group();
        group.setId("group-id");
        group.setMailNickname("my-group");
        group.setDisplayName("My Group");
        group.setMail("group@example.com");
        group.setMailEnabled(true);
        group.setSecurityEnabled(false);
        group.setGroupTypes(List.of("Unified", "DynamicMembership"));
        group.setProxyAddresses(List.of("SMTP:group@example.com", "smtp:group2@example.com"));
        group.setDescription("Description test");
        group.setVisibility("Public");

        Set<String> attributesToGet = new HashSet<>(Arrays.asList(
                "displayName", AzureAttributes.GROUP_MAIL_NICKNAME, "mail", "mailEnabled",
                "securityEnabled", "groupTypes", "proxyAddresses", "description", "visibility"));

        ConnectorObject result = connector.fromGroup(group, attributesToGet);

        assertEquals("My Group", singleValue(result, "displayName"));
        assertEquals("my-group", singleValue(result, AzureAttributes.GROUP_MAIL_NICKNAME));
        assertEquals("group@example.com", singleValue(result, "mail"));
        assertEquals(true, singleValue(result, "mailEnabled"));
        assertEquals(false, singleValue(result, "securityEnabled"));
        assertEquals(List.of("Unified", "DynamicMembership"), values(result, "groupTypes"));
        assertEquals(List.of("SMTP:group@example.com", "smtp:group2@example.com"),
                values(result, "proxyAddresses"));
        assertEquals("Description test", singleValue(result, "description"));
        assertEquals("Public", singleValue(result, "visibility"));
    }

    @Test
    void extractsLicenseAttributes() {
        UUID skuId = UUID.randomUUID();
        LicenseUnitsDetail prepaidUnits = new LicenseUnitsDetail();
        prepaidUnits.setEnabled(25);
        ServicePlanInfo firstPlan = new ServicePlanInfo();
        firstPlan.setServicePlanName("EXCHANGE_S_STANDARD");
        ServicePlanInfo secondPlan = new ServicePlanInfo();
        secondPlan.setServicePlanName("SHAREPOINTSTANDARD");

        SubscribedSku subscribedSku = new SubscribedSku();
        subscribedSku.setId("sku-object-id");
        subscribedSku.setSkuId(skuId);
        subscribedSku.setSkuPartNumber("ENTERPRISEPACK");
        subscribedSku.setAppliesTo("User");
        subscribedSku.setCapabilityStatus("Enabled");
        subscribedSku.setConsumedUnits(5);
        subscribedSku.setPrepaidUnits(prepaidUnits);
        subscribedSku.setServicePlans(List.of(firstPlan, secondPlan));
        subscribedSku.setOdataType("#microsoft.graph.subscribedSku");

        Set<String> attributesToGet = new HashSet<>(Arrays.asList(
                "id", "appliesTo", "capabilityStatus", "consumedUnits", "prepaidUnits",
                "servicePlans", "skuPartNumber", "oDataType"));

        ConnectorObject result = connector.fromLicense(subscribedSku, attributesToGet);

        assertEquals("sku-object-id", singleValue(result, "id"));
        assertEquals("User", singleValue(result, "appliesTo"));
        assertEquals("Enabled", singleValue(result, "capabilityStatus"));
        assertEquals("5", singleValue(result, "consumedUnits"));
        assertEquals("ENTERPRISEPACK", singleValue(result, "skuPartNumber"));
        assertEquals("#microsoft.graph.subscribedSku", singleValue(result, "oDataType"));
        assertNotNull(result.getAttributeByName("prepaidUnits"));
        assertEquals(2, values(result, "servicePlans").size());
        assertFalse(values(result, "servicePlans").isEmpty());
    }
}
