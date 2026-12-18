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

import com.microsoft.graph.models.AssignedLicense;
import com.microsoft.graph.models.AssignedPlan;
import com.microsoft.graph.models.DirectoryObject;
import com.microsoft.graph.models.DirectoryObjectCollectionResponse;
import com.microsoft.graph.models.Group;
import com.microsoft.graph.models.GroupCollectionResponse;
import com.microsoft.graph.models.ProvisionedPlan;
import com.microsoft.graph.models.SubscribedSku;
import com.microsoft.graph.models.User;
import com.microsoft.graph.models.UserCollectionResponse;
import com.microsoft.graph.users.item.assignlicense.AssignLicensePostRequestBody;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import net.tirasa.connid.bundles.azure.service.AzureClient;
import net.tirasa.connid.bundles.azure.utils.AzureAttributes;
import net.tirasa.connid.bundles.azure.utils.AzureFilter;
import net.tirasa.connid.bundles.azure.utils.AzureFilterOp;
import net.tirasa.connid.bundles.azure.utils.AzureUtils;
import org.identityconnectors.common.CollectionUtil;
import org.identityconnectors.common.StringUtil;
import org.identityconnectors.common.logging.Log;
import org.identityconnectors.common.security.GuardedString;
import org.identityconnectors.framework.common.exceptions.InvalidAttributeValueException;
import org.identityconnectors.framework.common.objects.Attribute;
import org.identityconnectors.framework.common.objects.AttributeBuilder;
import org.identityconnectors.framework.common.objects.AttributeUtil;
import org.identityconnectors.framework.common.objects.AttributesAccessor;
import org.identityconnectors.framework.common.objects.ConnectorObject;
import org.identityconnectors.framework.common.objects.ConnectorObjectBuilder;
import org.identityconnectors.framework.common.objects.Name;
import org.identityconnectors.framework.common.objects.ObjectClass;
import org.identityconnectors.framework.common.objects.OperationOptions;
import org.identityconnectors.framework.common.objects.OperationalAttributes;
import org.identityconnectors.framework.common.objects.PredefinedAttributes;
import org.identityconnectors.framework.common.objects.ResultsHandler;
import org.identityconnectors.framework.common.objects.Schema;
import org.identityconnectors.framework.common.objects.SearchResult;
import org.identityconnectors.framework.common.objects.Uid;
import org.identityconnectors.framework.common.objects.filter.FilterTranslator;
import org.identityconnectors.framework.spi.Configuration;
import org.identityconnectors.framework.spi.Connector;
import org.identityconnectors.framework.spi.ConnectorClass;
import org.identityconnectors.framework.spi.SearchResultsHandler;
import org.identityconnectors.framework.spi.operations.CreateOp;
import org.identityconnectors.framework.spi.operations.DeleteOp;
import org.identityconnectors.framework.spi.operations.SchemaOp;
import org.identityconnectors.framework.spi.operations.SearchOp;
import org.identityconnectors.framework.spi.operations.TestOp;
import org.identityconnectors.framework.spi.operations.UpdateOp;

@ConnectorClass(displayNameKey = "AzureConnector.connector.display",
        configurationClass = AzureConnectorConfiguration.class)
public class AzureConnector implements
        Connector, CreateOp, DeleteOp, SchemaOp, SearchOp<AzureFilter>, TestOp, UpdateOp {

    private static final Log LOG = Log.getLog(AzureConnector.class);

    @SuppressWarnings("unchecked")
    private static void doUserSetAttribute(final String name, final List<Object> values, final User user) {
        Object value = values.isEmpty() ? null : values.get(0);
        switch (name) {
            case "displayName" ->
                user.setDisplayName((String) value);
            case "id" ->
                user.setId((String) value);
            case "city" ->
                user.setCity((String) value);
            case "country" ->
                user.setCountry((String) value);
            case "department" ->
                user.setDepartment((String) value);
            case "businessPhones" ->
                user.setBusinessPhones(new ArrayList<>((List<String>) (List<?>) values));
            case "givenName" ->
                user.setGivenName((String) value);
            case "onPremisesImmutableId" ->
                user.setOnPremisesImmutableId((String) value);
            case "jobTitle" ->
                user.setJobTitle((String) value);
            case "mail" ->
                user.setMail((String) value);
            case "mobilePhone" ->
                user.setMobilePhone((String) value);
            case "passwordPolicies" ->
                user.setPasswordPolicies((String) value);
            case "preferredLanguage" ->
                user.setPreferredLanguage((String) value);
            case "officeLocation" ->
                user.setOfficeLocation((String) value);
            case "postalCode" ->
                user.setPostalCode((String) value);
            case "state" ->
                user.setState((String) value);
            case "streetAddress" ->
                user.setStreetAddress((String) value);
            case "surname" ->
                user.setSurname((String) value);
            case "usageLocation" ->
                user.setUsageLocation((String) value);
            case "userPrincipalName" ->
                user.setUserPrincipalName((String) value);
            case "companyName" ->
                user.setCompanyName((String) value);
            case "creationType" ->
                user.setCreationType((String) value);
            case "employeeId" ->
                user.setEmployeeId((String) value);
            case "onPremisesDistinguishedName" ->
                user.setOnPremisesDistinguishedName((String) value);
            case "onPremisesSecurityIdentifier" ->
                user.setOnPremisesSecurityIdentifier((String) value);
            case "showInAddressList" ->
                user.setShowInAddressList((Boolean) value);
            case "proxyAddresses" ->
                user.setProxyAddresses(new ArrayList<>((List<String>) (List<?>) values));
            case "userType" ->
                user.setUserType((String) value);
            case "otherMails" ->
                user.setOtherMails(new ArrayList<>((List<String>) (List<?>) values));
            case "provisionedPlans" ->
                user.setProvisionedPlans(new ArrayList<>((List<ProvisionedPlan>) (List<?>) values));
            case "assignedLicenses" ->
                user.setAssignedLicenses(new ArrayList<>((List<AssignedLicense>) (List<?>) values));
            case "assignedPlans" ->
                user.setAssignedPlans(new ArrayList<>((List<AssignedPlan>) (List<?>) values));
            default -> {
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static void doGroupSetAttribute(final String name, final List<Object> values, final Group group) {
        Object value = values.isEmpty() ? null : values.get(0);
        switch (name) {
            case "id" ->
                group.setId((String) value);
            case "mail" ->
                group.setMail((String) value);
            case "mailEnabled" ->
                group.setMailEnabled((Boolean) value);
            case "onPremisesSecurityIdentifier" ->
                group.setOnPremisesSecurityIdentifier((String) value);
            case "proxyAddresses" ->
                group.setProxyAddresses(new ArrayList<>((List<String>) (List<?>) values));
            case "description" ->
                group.setDescription((String) value);
            case "securityEnabled" ->
                group.setSecurityEnabled((Boolean) value);
            case "classification" ->
                group.setClassification((String) value);
            case "groupTypes" ->
                group.setGroupTypes(new ArrayList<>((List<String>) (List<?>) values));
            case "preferredLanguage" ->
                group.setPreferredLanguage((String) value);
            case "securityIdentifier" ->
                group.setSecurityIdentifier((String) value);
            case "theme" ->
                group.setTheme((String) value);
            case "visibility" ->
                group.setVisibility((String) value);
            case AzureAttributes.GROUP_MAIL_NICKNAME ->
                group.setMailNickname((String) value);
            case AzureAttributes.GROUP_DISPLAY_NAME ->
                group.setDisplayName((String) value);
            case "allowExternalSenders" ->
                group.setAllowExternalSenders((Boolean) value);
            case "autoSubscribeNewMembers" ->
                group.setAutoSubscribeNewMembers((Boolean) value);
            case "preferredDataLocation" ->
                group.setPreferredDataLocation((String) value);
            default -> {
            }
        }
    }

    private static void addAttribute(final Set<Attribute> attrs, final String name, final Object value) {
        if (value == null) {
            return;
        }

        if (value instanceof Boolean) {
            attrs.add(AttributeBuilder.build(name, value));
        } else if (value instanceof Collection<?> collection) {
            attrs.add(AttributeBuilder.build(name, collection.stream()
                    .map(elem -> elem == null ? "" : elem.toString())
                    .toList()));
        } else {
            attrs.add(AttributeBuilder.build(name, value.toString()));
        }
    }

    private AzureConnectorConfiguration configuration;

    private Schema schema;

    private AzureClient client;

    @Override
    public Configuration getConfiguration() {
        return configuration;
    }

    @Override
    public void init(final Configuration configuration) {
        LOG.ok("Init");

        this.configuration = (AzureConnectorConfiguration) configuration;
        this.configuration.validate();

        client = new AzureClient(this.configuration);

        LOG.ok("Connector {0} successfully inited", getClass().getName());
    }

    @Override
    public void dispose() {
        LOG.ok("Configuration cleanup");

        configuration = null;
    }

    @Override
    public void test() {
        LOG.ok("connector TEST");

        if (configuration != null) {

            try {
                if (client.getAllUsers(1) != null) {
                    LOG.ok("Test was successful");
                } else {
                    AzureUtils.handleGeneralError("Test error. Problems with client service");
                }
            } catch (RuntimeException e) {
                AzureUtils.wrapGeneralError("While testing Azure Graph connection", e);
            }

        } else {
            LOG.error("Error with establishing connection while testing. " + "No instance of the configuration class");
        }
    }

    @Override
    public Schema schema() {
        LOG.ok("Building SCHEMA definition");

        if (schema == null) {
            schema = AzureAttributes.buildSchema();
        }
        return schema;
    }

    @Override
    public FilterTranslator<AzureFilter> createFilterTranslator(
            final ObjectClass objectClass,
            final OperationOptions options) {

        LOG.ok("check the ObjectClass");
        if (objectClass == null) {
            throw new IllegalArgumentException("Object class not supported");
        }
        LOG.ok("The ObjectClass is ok");
        return new AzureFilterTranslator(objectClass);
    }

    @Override
    public void executeQuery(
            final ObjectClass objectClass,
            final AzureFilter query,
            final ResultsHandler handler,
            final OperationOptions options) {

        LOG.ok("Connector READ");

        Attribute key = null;
        boolean moreFilters = true;
        if (query != null) {
            Attribute filterAttr = query.getAttribute();
            if (filterAttr instanceof Uid) {
                key = filterAttr;
            } else if (ObjectClass.ACCOUNT.equals(objectClass) || ObjectClass.GROUP.equals(objectClass)) {
                key = filterAttr;
            }
            if (key == null && !query.getFilters().isEmpty()) {
                moreFilters = false;
            }
        }

        Set<String> attributesToGet = new HashSet<>();
        if (options.getAttributesToGet() != null) {
            attributesToGet.addAll(Arrays.asList(options.getAttributesToGet()));
        }

        if (ObjectClass.ACCOUNT.equals(objectClass)) {
            if (key == null && moreFilters) {
                List<User> users = null;
                int remainingResults = -1;
                int pagesSize = options.getPageSize() != null ? options.getPageSize() : -1;
                String cookie = options.getPagedResultsCookie();

                try {
                    if (pagesSize != -1) {
                        UserCollectionResponse response;
                        if (StringUtil.isNotBlank(cookie)) {
                            response = client.getAllUsersNextPage(cookie);
                        } else {
                            response = client.getAllUsers(pagesSize);
                        }
                        users = response.getValue();
                        cookie = response.getOdataNextLink();
                    } else {
                        users = client.getAllUsers();
                    }
                } catch (Exception e) {
                    AzureUtils.wrapGeneralError("While getting Users!", e);
                }

                if (users != null) {
                    users.forEach(user -> handler.handle(fromUser(user, attributesToGet)));
                }

                if (handler instanceof SearchResultsHandler) {
                    ((SearchResultsHandler) handler).handleResult(new SearchResult(cookie, remainingResults));
                }
            } else {
                if (AzureFilterOp.EQUALS == query.getFilterOp()
                        && (Uid.NAME.equals(key.getName())
                        || AzureAttributes.USER_ID.equals(key.getName()))) {

                    User result = null;
                    try {
                        result = client.getUser(AttributeUtil.getAsStringValue(key));
                    } catch (Exception e) {
                        AzureUtils.wrapGeneralError("While getting User : "
                                + key.getName() + " - " + AttributeUtil.getAsStringValue(key), e);
                    }
                    if (result != null) {
                        handler.handle(fromUser(result, attributesToGet));
                    }
                } else {
                    List<User> result = null;
                    try {
                        result = client.getUsersFilteredBy(query);
                    } catch (Exception e) {
                        AzureUtils.wrapGeneralError("While searching with key : "
                                + key.getName() + " - " + AttributeUtil.getAsStringValue(key), e);
                    }
                    if (result != null) {
                        result.forEach(user -> handler.handle(fromUser(user, attributesToGet)));
                    }
                }
            }

        } else if (ObjectClass.GROUP.equals(objectClass)) {
            if (key == null && moreFilters) {
                List<Group> groups = null;
                int remainingResults = -1;
                int pagesSize = options.getPageSize() != null ? options.getPageSize() : -1;
                String cookie = options.getPagedResultsCookie();

                try {
                    if (pagesSize != -1) {
                        GroupCollectionResponse response;
                        if (StringUtil.isNotBlank(cookie)) {
                            response = client.getAllGroupsNextPage(cookie);
                        } else {
                            response = client.getAllGroups(pagesSize);
                        }
                        groups = response.getValue();
                        cookie = response.getOdataNextLink();
                    } else {
                        groups = client.getAllGroups();
                    }
                } catch (Exception e) {
                    AzureUtils.wrapGeneralError("While getting Groups!", e);
                }

                if (groups != null) {
                    groups.forEach(group -> handler.handle(fromGroup(group, attributesToGet)));
                }

                if (handler instanceof SearchResultsHandler searchResultsHandler) {
                    searchResultsHandler.handleResult(new SearchResult(cookie, remainingResults));
                }

            } else {
                if (AzureFilterOp.EQUALS == query.getFilterOp() && (Uid.NAME.equals(key.getName())
                        || AzureAttributes.GROUP_ID.equals(key.getName()))) {
                    Group result = null;
                    try {
                        result = client.getGroup(AttributeUtil.getAsStringValue(key));
                    } catch (Exception e) {
                        AzureUtils.wrapGeneralError("While getting Group!", e);
                    }
                    if (result != null) {
                        handler.handle(fromGroup(result, attributesToGet));
                    }
                } else {
                    List<Group> result = null;
                    try {
                        result = client.getGroupsFilteredBy(query);
                    } catch (Exception e) {
                        AzureUtils.wrapGeneralError("While searching with key : "
                                + key.getName() + " - " + AttributeUtil.getAsStringValue(key), e);
                    }
                    if (result != null) {
                        result.forEach(group -> handler.handle(fromGroup(group, attributesToGet)));
                    }
                }
            }
        } else if (new ObjectClass(AzureAttributes.AZURE_LICENSE_NAME).equals(objectClass)) {
            if (key == null) {
                List<SubscribedSku> subscribedSkus = null;
                try {
                    subscribedSkus = client.getCurrentTenantSubscriptions();
                } catch (Exception e) {
                    AzureUtils.wrapGeneralError("While getting subscriptions!", e);
                }

                if (subscribedSkus != null) {
                    for (SubscribedSku subscribedSku : subscribedSkus) {
                        handler.handle(fromLicense(subscribedSku, attributesToGet));
                    }
                }

                if (handler instanceof SearchResultsHandler searchResultsHandler) {
                    searchResultsHandler.handleResult(new SearchResult(null, -1));
                }
            }
        } else {
            LOG.warn("Search of type " + objectClass.getObjectClassValue() + " is not supported");
            throw new UnsupportedOperationException("Search of type"
                    + objectClass.getObjectClassValue() + " is not supported");
        }

    }

    @Override
    public Uid create(
            final ObjectClass objectClass,
            final Set<Attribute> createAttributes,
            final OperationOptions options) {

        LOG.ok("Connector CREATE");

        if (CollectionUtil.isEmpty(createAttributes)) {
            AzureUtils.handleGeneralError("Set of Attributes value is null or empty");
        }

        final AttributesAccessor accessor = new AttributesAccessor(createAttributes);

        String id = accessor.findString(AzureAttributes.USER_ID);
        if (configuration.getRestoreItems() && id != null && client.getDeletedDirectoryObject(id) != null) {
            DirectoryObject directoryObject = client.restoreDirectoryObject(id);
            return new Uid(directoryObject.getId());
        }

        if (ObjectClass.ACCOUNT.equals(objectClass)) {
            User user = new User();
            User createdUser = new User();
            String username = accessor.findString(AzureAttributes.USER_MAIL_NICKNAME);
            if (username == null) {
                username = accessor.findString(Name.NAME);
            }

            List<Object> licenses = accessor.findList(AzureAttributes.AZURE_LICENSE_NAME);

            // handle mandatory attributes (some attributes are handled by Service class)
            user.setDisplayName(accessor.findString(AzureAttributes.USER_DISPLAY_NAME));
            user.setMailNickname(username);

            accessor.getPassword().access(pwd -> user.setPasswordProfile(AzureUtils.createPassword(new String(pwd))));

            user.setAccountEnabled(accessor.getEnabled(true));

            createAttributes.stream().
                    filter(attribute -> attribute.getValue() != null).
                    forEach(attribute -> doUserSetAttribute(attribute.getName(), attribute.getValue(), user));
            try {
                createdUser = client.createUser(user);
            } catch (Exception e) {
                AzureUtils.wrapGeneralError("Could not create User : " + username, e);
            }

            // memberships
            List<Object> groups = accessor.findList(PredefinedAttributes.GROUPS_NAME);
            if (!CollectionUtil.isEmpty(groups)) {
                for (Object group : groups) {
                    try {
                        client.addUserToGroup(createdUser.getId(), group.toString());
                    } catch (Exception e) {
                        LOG.error("Could not add User {0} to Group {1} ", createdUser.getId(), group, e);
                    }
                }
            }

            // licenses
            if (!CollectionUtil.isEmpty(licenses)) {
                for (Object license : licenses) {
                    // executing an assignment per single license in order to skip errors from invalid licenses
                    AssignedLicense assignedLicense = new AssignedLicense();
                    assignedLicense.setSkuId(UUID.fromString(license.toString()));
                    AssignLicensePostRequestBody body = new AssignLicensePostRequestBody();
                    body.setAddLicenses(List.of(assignedLicense));

                    try {
                        client.assignLicense(createdUser.getId(), body);
                    } catch (RuntimeException ex) {
                        LOG.error("While assigning license {0} to user {1}", license, createdUser, ex);
                    }
                }
            }

            return new Uid(createdUser.getId());
        }

        if (ObjectClass.GROUP.equals(objectClass)) {
            String groupName = accessor.findString(AzureAttributes.GROUP_MAIL_NICKNAME);
            if (groupName == null) {
                groupName = accessor.findString(Name.NAME);
            }
            String displayName = accessor.findString(AzureAttributes.GROUP_DISPLAY_NAME);

            Group group = new Group();
            // handle mandatory attributes (some attributes are handled by Service class)
            group.setDisplayName(displayName);
            group.setMailNickname(groupName);

            createAttributes.stream().filter(attribute -> attribute.getValue() != null).
                    forEach(attribute -> doGroupSetAttribute(attribute.getName(), attribute.getValue(), group));

            try {
                return new Uid(client.createGroup(group).getId());
            } catch (Exception e) {
                AzureUtils.wrapGeneralError("Could not create Group : " + groupName, e);
            }
        }

        LOG.warn("Create of type " + objectClass.getObjectClassValue() + " is not supported");
        throw new UnsupportedOperationException("Create of type"
                + objectClass.getObjectClassValue() + " is not supported");
    }

    @Override
    public void delete(final ObjectClass objectClass, final Uid uid, final OperationOptions options) {
        LOG.ok("Connector DELETE");

        if (StringUtil.isBlank(uid.getUidValue())) {
            LOG.error("Uid not provided or empty ");
            throw new InvalidAttributeValueException("Uid value not provided or empty");
        }

        if (objectClass == null) {
            LOG.error("Object value not provided ");
            throw new InvalidAttributeValueException("Object value not provided");
        }

        if (ObjectClass.ACCOUNT.equals(objectClass)) {
            try {
                DirectoryObjectCollectionResponse groups =
                        client.getAllGroupsForUser(uid.getUidValue());

                while (groups != null) {
                    groups.getValue().stream().filter(Group.class::isInstance).map(Group.class::cast).
                            forEach(group -> client.
                                    deleteUserFromGroup(uid.getUidValue(), group.getId()));

                    // Get the next page
                    String odataNextLink = groups.getOdataNextLink();
                    if (odataNextLink == null || odataNextLink.isEmpty()) {
                        break;
                    } else {
                        groups = client.getAllGroupsForUser(uid.getUidValue(), odataNextLink);
                    }
                }
            } catch (Exception e) {
                LOG.error("Could not delete User {0} from Groups", uid.getUidValue());
            }

            try {
                client.deleteUser(uid.getUidValue());
            } catch (Exception e) {
                AzureUtils.wrapGeneralError("Could not delete User " + uid.getUidValue(), e);
            }

        } else if (ObjectClass.GROUP.equals(objectClass)) {
            try {
                client.deleteGroup(uid.getUidValue());
            } catch (Exception e) {
                AzureUtils.wrapGeneralError("Could not delete Group " + uid.getUidValue(), e);
            }

        } else {
            LOG.warn("Delete of type " + objectClass.getObjectClassValue() + " is not supported");
            throw new UnsupportedOperationException("Delete of type"
                    + objectClass.getObjectClassValue() + " is not supported");
        }
    }

    @Override
    public Uid update(
            final ObjectClass objectClass,
            final Uid uid,
            final Set<Attribute> replaceAttributes,
            final OperationOptions options) {

        LOG.ok("Connector UPDATE");

        if (replaceAttributes == null || replaceAttributes.isEmpty()) {
            AzureUtils.handleGeneralError("Set of Attributes value is null or empty");
        }

        final AttributesAccessor accessor = new AttributesAccessor(replaceAttributes);

        if (ObjectClass.ACCOUNT.equals(objectClass)) {
            Uid returnUid = uid;

            String displayName = accessor.findString(AzureAttributes.USER_DISPLAY_NAME);
            Attribute status = accessor.find(AzureAttributes.USER_ACCOUNT_ENABLED);
            List<Object> licenses = accessor.findList(AzureAttributes.AZURE_LICENSE_NAME);

            if (displayName == null) {
                AzureUtils.handleGeneralError("The " + AzureAttributes.USER_DISPLAY_NAME
                        + " property cannot be cleared during updates");
            }

            User user = new User();
            user.setId(uid.getUidValue());

            if (status == null
                    || status.getValue() == null
                    || status.getValue().isEmpty()) {
                LOG.warn("{0} attribute value not correct, can't handle User status update",
                        OperationalAttributes.ENABLE_NAME);
            } else {
                user.setAccountEnabled(Boolean.valueOf(status.getValue().get(0).toString()));
            }

            try {
                replaceAttributes.stream().filter(attribute -> attribute.getValue() != null).
                        forEach(attribute -> doUserSetAttribute(attribute.getName(), attribute.getValue(), user));

                // password
                if (accessor.getPassword() != null) {
                    accessor.getPassword().
                            access(pwd -> user.setPasswordProfile(AzureUtils.createPassword(new String(pwd))));
                }

                client.updateUser(user);

                returnUid = new Uid(user.getId());
            } catch (Exception e) {
                AzureUtils.wrapGeneralError("Could not update User " + uid.getUidValue() + " from attributes ", e);
            }

            // memberships
            Set<String> ownGroups = new HashSet<>();
            try {
                DirectoryObjectCollectionResponse groups =
                        client.getAllGroupsForUser(uid.getUidValue());

                while (groups != null) {
                    groups.getValue().stream().filter(Group.class::isInstance).map(Group.class::cast).
                            forEach(group -> client.
                                    deleteUserFromGroup(uid.getUidValue(), group.getId()));

                    // Get the next page
                    String odataNextLink = groups.getOdataNextLink();
                    if (odataNextLink == null || odataNextLink.isEmpty()) {
                        break;
                    } else {
                        groups = client.getAllGroupsForUser(uid.getUidValue(), odataNextLink);
                    }
                }
            } catch (Exception ex) {
                LOG.error(ex, "Could not list groups for User {0}", uid.getUidValue());
            }

            List<Object> groups = CollectionUtil.nullAsEmpty(accessor.findList(PredefinedAttributes.GROUPS_NAME));
            for (Object group : groups) {
                if (!ownGroups.contains(group.toString())) {
                    try {
                        client.addUserToGroup(returnUid.getUidValue(), group.toString());
                        LOG.ok("User added to Group: {0} after update", group);
                    } catch (Exception e) {
                        LOG.error(e, "Could not add User {0} to Group {1} ", returnUid.getUidValue(), group);
                    }
                }
            }
            for (String group : ownGroups) {
                if (!groups.contains(group)) {
                    try {
                        client.deleteUserFromGroup(returnUid.getUidValue(), group);
                        LOG.ok("User removed from group: {0} after update", group);
                    } catch (Exception e) {
                        LOG.error(e, "Could not remove Group {0} from User {1} ", group, returnUid.getUidValue());
                    }
                }
            }

            // licenses
            User updatedUser = client.getUser(returnUid.getUidValue());
            if (updatedUser == null) {
                LOG.error("While reading user {0} after update in order to handle licenses update",
                        returnUid.getUidValue());
            } else {
                List<UUID> assignedSkuIds = new ArrayList<>();
                if (updatedUser.getAssignedLicenses() != null) {
                    for (AssignedLicense assignedLicense : updatedUser.getAssignedLicenses()) {
                        assignedSkuIds.add(assignedLicense.getSkuId());
                    }
                }

                if (CollectionUtil.isEmpty(licenses)) {
                    if (!assignedSkuIds.isEmpty()) {
                        AssignLicensePostRequestBody body = new AssignLicensePostRequestBody();
                        body.setRemoveLicenses(assignedSkuIds);

                        try {
                            client.assignLicense(user.getId(), body);
                        } catch (RuntimeException ex) {
                            LOG.error(ex, "While removing licenses from user {0}", user);
                        }
                    }
                } else {
                    List<UUID> toRemove = new ArrayList<>();
                    List<UUID> newLicenses = new ArrayList<>();
                    for (Object license : licenses) {
                        newLicenses.add(UUID.fromString(license.toString()));
                    }
                    for (UUID assignedSkuId : assignedSkuIds) {
                        if (!newLicenses.contains(assignedSkuId)) {
                            toRemove.add(assignedSkuId);
                        }
                    }
                    for (UUID newLicense : newLicenses) {
                        if (!assignedSkuIds.contains(newLicense)) {
                            AssignedLicense assignedLicense = new AssignedLicense();
                            assignedLicense.setSkuId(newLicense);
                            AssignLicensePostRequestBody body = new AssignLicensePostRequestBody();
                            body.setAddLicenses(List.of(assignedLicense));

                            // executing an assignment per single license in order to skip errors from invalid licenses
                            try {
                                client.assignLicense(user.getId(), body);
                            } catch (RuntimeException ex) {
                                LOG.error(ex, "While assigning license {0} to user {1}", newLicense, user);
                            }
                        }
                    }

                    if (!toRemove.isEmpty()) {
                        AssignLicensePostRequestBody body = new AssignLicensePostRequestBody();
                        body.setRemoveLicenses(toRemove);

                        try {
                            client.assignLicense(user.getId(), body);
                        } catch (RuntimeException ex) {
                            LOG.error(ex, "While removing licenses from user {0}", user);
                        }
                    }
                }
            }

            return returnUid;
        } else if (ObjectClass.GROUP.equals(objectClass)) {
            Uid returnUid = uid;

            // group name
            String groupID = accessor.findString(AzureAttributes.GROUP_ID);
            if (groupID == null) {
                groupID = accessor.findString(Name.NAME);
            }
            String mailNickname = accessor.findString(AzureAttributes.GROUP_MAIL_NICKNAME);
            String displayName = accessor.findString(AzureAttributes.GROUP_DISPLAY_NAME);

            Group group = new Group();
            group.setId(uid.getUidValue());

            if (!uid.getUidValue().equals(groupID)) {
                LOG.info("Update - uid value different from Group ID");

                group.setMailNickname(mailNickname);
                group.setDisplayName(displayName);
            }

            try {
                replaceAttributes.stream().filter(attribute -> attribute.getValue() != null).
                        forEach(attribute -> doGroupSetAttribute(attribute.getName(), attribute.getValue(), group));
                client.updateGroup(group);

                returnUid = new Uid(group.getId());
            } catch (Exception e) {
                AzureUtils.wrapGeneralError("Could not update Group " + uid.getUidValue() + " from attributes ", e);
            }

            return returnUid;

        } else {
            LOG.warn("Update of type {0} is not supported", objectClass.getObjectClassValue());
            throw new UnsupportedOperationException("Update of type"
                    + objectClass.getObjectClassValue() + " is not supported");
        }
    }

    public AzureClient getClient() {
        return client;
    }

    protected ConnectorObject fromUser(final User user, final Set<String> attributesToGet) {
        ConnectorObjectBuilder builder = new ConnectorObjectBuilder();
        builder.setObjectClass(ObjectClass.ACCOUNT);
        builder.setUid(user.getId());
        builder.setName(user.getUserPrincipalName());

        try {
            Set<Attribute> attrs = new HashSet<>();

            if (user.getPasswordProfile() != null && user.getPasswordProfile().getPassword() != null) {
                attrs.add(AttributeBuilder.build(AzureAttributes.USER_PASSWORD_PROFILE,
                        new GuardedString(user.getPasswordProfile().getPassword().toCharArray())));
            }

            addAttribute(attrs, AzureAttributes.USER_ACCOUNT_ENABLED, user.getAccountEnabled());
            addAttribute(attrs, "displayName", user.getDisplayName());
            addAttribute(attrs, "id", user.getId());
            addAttribute(attrs, "userPrincipalName", user.getUserPrincipalName());
            addAttribute(attrs, "city", user.getCity());
            addAttribute(attrs, "country", user.getCountry());
            addAttribute(attrs, "department", user.getDepartment());
            addAttribute(attrs, "businessPhones", user.getBusinessPhones());
            addAttribute(attrs, "givenName", user.getGivenName());
            addAttribute(attrs, "onPremisesImmutableId", user.getOnPremisesImmutableId());
            addAttribute(attrs, "jobTitle", user.getJobTitle());
            addAttribute(attrs, "mail", user.getMail());
            addAttribute(attrs, "mobilePhone", user.getMobilePhone());
            addAttribute(attrs, "preferredLanguage", user.getPreferredLanguage());
            addAttribute(attrs, "officeLocation", user.getOfficeLocation());
            addAttribute(attrs, "postalCode", user.getPostalCode());
            addAttribute(attrs, "state", user.getState());
            addAttribute(attrs, "streetAddress", user.getStreetAddress());
            addAttribute(attrs, "surname", user.getSurname());
            addAttribute(attrs, "usageLocation", user.getUsageLocation());
            addAttribute(attrs, "companyName", user.getCompanyName());
            addAttribute(attrs, "creationType", user.getCreationType());
            addAttribute(attrs, "employeeId", user.getEmployeeId());
            addAttribute(attrs, "onPremisesDistinguishedName", user.getOnPremisesDistinguishedName());
            addAttribute(attrs, "onPremisesSecurityIdentifier", user.getOnPremisesSecurityIdentifier());
            addAttribute(attrs, "showInAddressList", user.getShowInAddressList());
            addAttribute(attrs, "proxyAddresses", user.getProxyAddresses());
            addAttribute(attrs, "userType", user.getUserType());
            addAttribute(attrs, "otherMails", user.getOtherMails());
            addAttribute(attrs, "provisionedPlans", user.getProvisionedPlans() == null
                    ? null
                    : user.getProvisionedPlans().stream()
                            .map(ProvisionedPlan::getService)
                            .toList());
            addAttribute(attrs, "assignedLicenses", user.getAssignedLicenses() == null
                    ? null
                    : user.getAssignedLicenses().stream()
                            .map(assignedLicense -> assignedLicense.getSkuId() == null
                                    ? ""
                                    : assignedLicense.getSkuId().toString())
                            .toList());
            addAttribute(attrs, "assignedPlans", user.getAssignedPlans() == null
                    ? null
                    : user.getAssignedPlans().stream()
                            .map(assignedPlan -> assignedPlan.getServicePlanId() == null
                                    ? ""
                                    : assignedPlan.getServicePlanId().toString())
                            .toList());

            for (Attribute toAttribute : attrs) {
                String attributeName = toAttribute.getName();
                for (String attributeToGetName : attributesToGet) {
                    if (OperationalAttributes.ENABLE_NAME.equals(attributeToGetName)
                            && AzureAttributes.USER_ACCOUNT_ENABLED.equals(attributeName)) {
                        builder.addAttribute(OperationalAttributes.ENABLE_NAME, toAttribute.getValue());
                        break;
                    } else if (attributeName.equals(attributeToGetName)) {
                        builder.addAttribute(toAttribute);
                        break;
                    }
                }
            }
        } catch (IllegalArgumentException ex) {
            LOG.error(ex, "While converting to attributes");
        }

        if (attributesToGet.contains(PredefinedAttributes.GROUPS_NAME)) {
            DirectoryObjectCollectionResponse groups = client.getAllGroupsForUser(user.getId());

            List<String> groupNames = new ArrayList<>();
            while (groups != null) {
                groups.getValue().stream().filter(Group.class::isInstance).map(Group.class::cast).
                        forEach(group -> groupNames.add(group.getMailNickname()));

                // Get the next page
                String odataNextLink = groups.getOdataNextLink();
                if (odataNextLink == null || odataNextLink.isEmpty()) {
                    break;
                } else {
                    groups = client.getAllGroupsForUser(user.getId(), odataNextLink);
                }
            }
            builder.addAttribute(AttributeBuilder.build(PredefinedAttributes.GROUPS_NAME, groupNames));
        }

        return builder.build();
    }

    protected ConnectorObject fromGroup(final Group group, final Set<String> attributesToGet) {
        ConnectorObjectBuilder builder = new ConnectorObjectBuilder();
        builder.setObjectClass(ObjectClass.GROUP);
        builder.setUid(group.getId());
        builder.setName(group.getMailNickname());

        try {
            Set<Attribute> attrs = new HashSet<>();

            addAttribute(attrs, "id", group.getId());
            addAttribute(attrs, "mail", group.getMail());
            addAttribute(attrs, "mailEnabled", group.getMailEnabled());
            addAttribute(attrs, "onPremisesSecurityIdentifier", group.getOnPremisesSecurityIdentifier());
            addAttribute(attrs, "proxyAddresses", group.getProxyAddresses());
            addAttribute(attrs, "description", group.getDescription());
            addAttribute(attrs, "securityEnabled", group.getSecurityEnabled());
            addAttribute(attrs, "classification", group.getClassification());
            addAttribute(attrs, "groupTypes", group.getGroupTypes());
            addAttribute(attrs, "preferredLanguage", group.getPreferredLanguage());
            addAttribute(attrs, "securityIdentifier", group.getSecurityIdentifier());
            addAttribute(attrs, "theme", group.getTheme());
            addAttribute(attrs, "visibility", group.getVisibility());
            addAttribute(attrs, AzureAttributes.GROUP_MAIL_NICKNAME, group.getMailNickname());
            addAttribute(attrs, AzureAttributes.GROUP_DISPLAY_NAME, group.getDisplayName());
            addAttribute(attrs, "allowExternalSenders", group.getAllowExternalSenders());
            addAttribute(attrs, "autoSubscribeNewMembers", group.getAutoSubscribeNewMembers());
            addAttribute(attrs, "preferredDataLocation", group.getPreferredDataLocation());

            for (Attribute toAttribute : attrs) {
                String attributeName = toAttribute.getName();
                for (String attributeToGetName : attributesToGet) {
                    if (attributeName.equals(attributeToGetName)) {
                        builder.addAttribute(toAttribute);
                        break;
                    }
                }
            }
        } catch (IllegalArgumentException ex) {
            LOG.error(ex, "While converting to attributes");
        }

        if (attributesToGet.contains(AzureAttributes.GROUP_ID)) {
            builder.addAttribute(AttributeBuilder.build(AzureAttributes.GROUP_ID, group.getId()));
        }

        if (attributesToGet.contains(PredefinedAttributes.GROUPS_NAME)) {
            List<String> groupNames = client.getAllGroupsForGroup(group.getId()).
                    stream().map(Group::getMailNickname).
                    collect(Collectors.toList());
            builder.addAttribute(AttributeBuilder.build(PredefinedAttributes.GROUPS_NAME, groupNames));
        }

        return builder.build();
    }

    ConnectorObject fromLicense(final SubscribedSku subscribedSku, final Set<String> attributesToGet) {
        ConnectorObjectBuilder builder = new ConnectorObjectBuilder();
        builder.setObjectClass(new ObjectClass(AzureAttributes.AZURE_LICENSE_NAME));
        builder.setUid(subscribedSku.getId());
        builder.setName(String.valueOf(subscribedSku.getSkuId()));

        try {
            Set<Attribute> attrs = new HashSet<>();

            addAttribute(attrs, "id", subscribedSku.getId());
            addAttribute(attrs, "appliesTo", subscribedSku.getAppliesTo());
            addAttribute(attrs, "capabilityStatus", subscribedSku.getCapabilityStatus());
            addAttribute(attrs, "consumedUnits", subscribedSku.getConsumedUnits());
            addAttribute(attrs, "prepaidUnits", subscribedSku.getPrepaidUnits());
            addAttribute(attrs, "servicePlans", subscribedSku.getServicePlans());
            addAttribute(attrs, "skuPartNumber", subscribedSku.getSkuPartNumber());
            addAttribute(attrs, "oDataType", subscribedSku.getOdataType());

            for (Attribute toAttribute : attrs) {
                String attributeName = toAttribute.getName();
                for (String attributeToGetName : attributesToGet) {
                    if (attributeName.equals(attributeToGetName)) {
                        builder.addAttribute(toAttribute);
                        break;
                    }
                }
            }
        } catch (IllegalArgumentException ex) {
            LOG.error(ex, "While converting to attributes");
        }

        if (attributesToGet.contains(AzureAttributes.AZURE_LICENSE_NAME)) {
            builder.addAttribute(AttributeBuilder.build(AzureAttributes.AZURE_LICENSE_NAME, subscribedSku.getId()));
        }

        return builder.build();
    }
}
