/**
 * Copyright (c) Istituto Nazionale di Fisica Nucleare (INFN). 2016-2021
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
package it.infn.mw.iam.notification;

import static java.util.Arrays.asList;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.ui.freemarker.FreeMarkerTemplateUtils;

import com.google.common.collect.Lists;

import freemarker.template.Configuration;
import freemarker.template.Template;
import freemarker.template.TemplateException;
import it.infn.mw.iam.api.account.password_reset.PasswordResetController;
import it.infn.mw.iam.dashboard.DashboardUrlResolver;
import it.infn.mw.iam.core.IamDeliveryStatus;
import it.infn.mw.iam.core.IamNotificationType;
import it.infn.mw.iam.notification.service.resolver.AdminNotificationDeliveryStrategy;
import it.infn.mw.iam.notification.service.resolver.GroupManagerNotificationDeliveryStrategy;
import it.infn.mw.iam.persistence.model.ClientDetailsEntity;
import it.infn.mw.iam.persistence.model.IamAccount;
import it.infn.mw.iam.persistence.model.IamAup;
import it.infn.mw.iam.persistence.model.IamEmailNotification;
import it.infn.mw.iam.persistence.model.IamGroupRequest;
import it.infn.mw.iam.persistence.model.IamNotificationReceiver;
import it.infn.mw.iam.persistence.model.IamRegistrationRequest;
import it.infn.mw.iam.persistence.model.IamX509Certificate;

public class TransientNotificationFactory implements NotificationFactory {

  private static final Logger LOG = LoggerFactory.getLogger(TransientNotificationFactory.class);
  private static final String RECIPIENT_FIELD = "recipient";
  private static final String ORGANISATION_NAME = "organisationName";
  private static final String USERNAME_FIELD = "username";
  private static final String GROUPNAME_FIELD = "groupName";
  private static final String MOTIVATION_FIELD = "motivation";
  private static final String AUP_PATH = "%s/iam/aup/sign";
  private static final String AUP_URL = "aupUrl";

  @Value("${iam.baseUrl}")
  private String baseUrl;

  @Value("${iam.organisation.name}")
  private String organisationName;

  private final DashboardUrlResolver dashboardUrls;
  private final Clock clock;
  private final NotificationProperties properties;
  private final AdminNotificationDeliveryStrategy adminNotificationDeliveryStrategy;
  private final GroupManagerNotificationDeliveryStrategy groupManagerDeliveryStrategy;
  private final Configuration freeMarkerConfiguration;

  public TransientNotificationFactory(Clock clock, Configuration fm, NotificationProperties np,
      AdminNotificationDeliveryStrategy ands, GroupManagerNotificationDeliveryStrategy gmds,
      DashboardUrlResolver dashboardUrls) {
    this.dashboardUrls = dashboardUrls;
    this.clock = clock;
    this.freeMarkerConfiguration = fm;
    this.properties = np;
    this.adminNotificationDeliveryStrategy = ands;
    this.groupManagerDeliveryStrategy = gmds;
  }

  @Override
  public IamEmailNotification createConfirmationMessage(IamRegistrationRequest request) {

    String recipient = request.getAccount().getUserInfo().getName();
    String confirmURL = String.format("%s/registration/verify/%s", baseUrl,
        request.getAccount().getConfirmationKey());

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put("confirmURL", confirmURL);
    model.put(ORGANISATION_NAME, organisationName);

    IamEmailNotification notification = createMessage("confirmRegistration.ftl", model,
        IamNotificationType.CONFIRMATION, properties.getSubject().get("confirmation"),
        asList(request.getAccount().getUserInfo().getEmail()));

    LOG.debug("Created confirmation message for registration request {}. Confirmation URL: {}",
        request.getUuid(), confirmURL);

    return notification;
  }

  @Override
  public IamEmailNotification createAccountActivatedMessage(IamRegistrationRequest request) {

    String recipient = request.getAccount().getUserInfo().getName();
    String resetPasswordUrl = String.format("%s%s/%s", baseUrl,
        PasswordResetController.BASE_TOKEN_URL, request.getAccount().getResetKey());

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);

    model.put("resetPasswordUrl", resetPasswordUrl);
    model.put(ORGANISATION_NAME, organisationName);
    model.put(USERNAME_FIELD, request.getAccount().getUsername());

    IamEmailNotification notification = createMessage("accountActivated.ftl", model,
        IamNotificationType.ACTIVATED, properties.getSubject().get("activated"),
        asList(request.getAccount().getUserInfo().getEmail()));

    LOG.debug(
        "Create account activated message for registration request {}. Reset password URL: {}",
        request.getUuid(), resetPasswordUrl);

    return notification;
  }

  @Override
  public IamEmailNotification createRequestRejectedMessage(IamRegistrationRequest request,
      Optional<String> motivation) {
    String recipient = request.getAccount().getUserInfo().getName();

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(ORGANISATION_NAME, organisationName);

    if (motivation.isPresent()) {
      model.put(MOTIVATION_FIELD, motivation.get());
    }

    return createMessage("requestRejected.ftl", model, IamNotificationType.REJECTED,
        properties.getSubject().get("rejected"),
        asList(request.getAccount().getUserInfo().getEmail()));
  }

  @Override
  public IamEmailNotification createAdminHandleRequestMessage(IamRegistrationRequest request) {
    String name = request.getAccount().getUserInfo().getName();
    String username = request.getAccount().getUsername();
    String email = request.getAccount().getUserInfo().getEmail();

    Map<String, Object> model = new HashMap<>();
    model.put("name", name);
    model.put(USERNAME_FIELD, username);
    model.put("email", email);
    model.put("indigoDashboardUrl", dashboardUrls.registrationRequestsUrl());
    model.put(ORGANISATION_NAME, organisationName);
    model.put("notes", request.getNotes());

    return createMessage("adminHandleRequest.ftl", model, IamNotificationType.CONFIRMATION,
        properties.getSubject().get("adminHandleRequest"),
        adminNotificationDeliveryStrategy.resolveAdminEmailAddresses());
  }

  @Override
  public IamEmailNotification createResetPasswordMessage(IamAccount account) {

    String recipient = account.getUserInfo().getName();
    String resetPasswordUrl = String.format("%s%s/%s", baseUrl,
        PasswordResetController.BASE_TOKEN_URL, account.getResetKey());

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put("resetPasswordUrl", resetPasswordUrl);
    model.put(ORGANISATION_NAME, organisationName);
    model.put(USERNAME_FIELD, account.getUsername());

    IamEmailNotification notification =
        createMessage("resetPassword.ftl", model, IamNotificationType.RESETPASSWD,
            properties.getSubject().get("resetPassword"), asList(account.getUserInfo().getEmail()));

    LOG.debug("Created reset password message for account {}. Reset password URL: {}",
        account.getUsername(), resetPasswordUrl);

    return notification;
  }

  @Override
  public IamEmailNotification createAdminHandleGroupRequestMessage(IamGroupRequest groupRequest) {
    String groupName = groupRequest.getGroup().getName();

    Map<String, Object> model = new HashMap<>();
    model.put("name", groupRequest.getAccount().getUserInfo().getName());
    model.put(USERNAME_FIELD, groupRequest.getAccount().getUsername());
    model.put(GROUPNAME_FIELD, groupName);
    model.put("notes", groupRequest.getNotes());
    model.put("indigoDashboardUrl", dashboardUrls.groupRequestsUrl());
    model.put(ORGANISATION_NAME, organisationName);

    String subject = String.format("New membership request for group %s", groupName);

    LOG.debug("Create group membership admin notification for request {}", groupRequest.getUuid());
    return createMessage("adminHandleGroupRequest.ftl", model, IamNotificationType.GROUP_MEMBERSHIP,
        subject,
        groupManagerDeliveryStrategy.resolveGroupManagersEmailAddresses(groupRequest.getGroup()));
  }

  @Override
  public IamEmailNotification createGroupMembershipApprovedMessage(IamGroupRequest groupRequest) {
    String recipient = groupRequest.getAccount().getUserInfo().getName();
    String groupName = groupRequest.getGroup().getName();
    String status = groupRequest.getStatus().name();

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(GROUPNAME_FIELD, groupName);
    model.put("status", status);
    model.put(ORGANISATION_NAME, organisationName);

    String subject =
        String.format("Membership request for group %s has been %s", groupName, status);

    IamEmailNotification notification =
        createMessage("groupMembershipApproved.ftl", model, IamNotificationType.GROUP_MEMBERSHIP,
            subject, asList(groupRequest.getAccount().getUserInfo().getEmail()));

    LOG.debug("Create group membership approved message for request {}", groupRequest.getUuid());
    return notification;
  }

  @Override
  public IamEmailNotification createGroupMembershipRejectedMessage(IamGroupRequest groupRequest) {
    String recipient = groupRequest.getAccount().getUserInfo().getName();
    String groupName = groupRequest.getGroup().getName();
    String status = groupRequest.getStatus().name();

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(GROUPNAME_FIELD, groupName);
    model.put("status", status);
    model.put("motivation", groupRequest.getMotivation());
    model.put(ORGANISATION_NAME, organisationName);

    String subject =
        String.format("Membership request for group %s has been %s", groupName, status);

    IamEmailNotification notification =
        createMessage("groupMembershipRejected.ftl", model, IamNotificationType.GROUP_MEMBERSHIP,
            subject, asList(groupRequest.getAccount().getUserInfo().getEmail()));

    LOG.debug("Create group membership approved message for request {}", groupRequest.getUuid());
    return notification;
  }

  @Override
  public IamEmailNotification createClientStatusChangedMessageFor(ClientDetailsEntity client,
      List<IamAccount> accounts) {
    Set<String> recipients = client.getContacts();

    Map<String, Object> model = new HashMap<>();
    model.put("clientId", client.getClientId());
    model.put("clientName", client.getClientName());
    model.put("isClientActive", client.isActive());
    model.put(ORGANISATION_NAME, organisationName);

    String subject = "Changed client status";

    for (IamAccount a : accounts) {
      recipients.add(a.getUserInfo().getEmail());
    }

    List<String> emails = Lists.newArrayList(recipients);

    if (emails.isEmpty()) {
      LOG.warn("No email to send notification to for client {}", client.getClientId());
      return null;
    }

    IamEmailNotification notification = createMessage("clientStatusChanged.ftl", model,
        IamNotificationType.CLIENT_STATUS, subject, emails);

    LOG.debug("Updated client status. Client id {}, active {}", client.getClientId(),
        client.isActive());
    return notification;
  }

  @Override
  public IamEmailNotification createAupReminderMessage(IamAccount account, IamAup aup) {
    String recipient = account.getUserInfo().getName();
    String aupUrl = String.format(AUP_PATH, baseUrl);

    LocalDate now = LocalDate.now();
    long signatureValidityInDays = aup.getSignatureValidityInDays();
    LocalDate signatureTime = account.getAupSignature()
      .getSignatureTime()
      .toInstant()
      .atZone(ZoneId.of("UTC"))
      .toLocalDate();
    LocalDate signatureValidTime = signatureTime.plusDays(signatureValidityInDays);
    long missingDays = ChronoUnit.DAYS.between(now, signatureValidTime);

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(AUP_URL, aupUrl);
    model.put(ORGANISATION_NAME, organisationName);
    model.put("missingDays", missingDays);

    String subject = "AUP signature reminder";

    IamEmailNotification notification = createMessage("signAupReminder.ftl", model,
        IamNotificationType.AUP_REMINDER, subject, asList(account.getUserInfo().getEmail()));

    LOG.debug("Created reminder message for signing the account {} AUP. Signing URL: {}",
        account.getUuid(), aupUrl);

    return notification;
  }

  @Override
  public IamEmailNotification createAupSignatureExpMessage(IamAccount account) {
    String recipient = account.getUserInfo().getName();
    String aupUrl = String.format(AUP_PATH, baseUrl);

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(AUP_URL, aupUrl);
    model.put(ORGANISATION_NAME, organisationName);

    String subject = "AUP signature expiration";

    IamEmailNotification notification = createMessage("aupExpirationMessage.ftl", model,
        IamNotificationType.AUP_EXPIRATION, subject, asList(account.getUserInfo().getEmail()));

    LOG.debug("Created AUP expiration message for the account {}. AUP signing URL: {}",
        account.getUuid(), aupUrl);

    return notification;

  }

  @Override
  public IamEmailNotification createAupSignatureRequestMessage(IamAccount account) {
    String recipient = account.getUserInfo().getName();
    String aupUrl = String.format(AUP_PATH, baseUrl);

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(AUP_URL, aupUrl);
    model.put(ORGANISATION_NAME, organisationName);

    String subject = "AUP signature request";

    IamEmailNotification notification =
        createMessage("aupSignatureRequest.ftl", model, IamNotificationType.AUP_SIGNATURE_REQUEST,
            subject, asList(account.getUserInfo().getEmail()));

    LOG.debug("Created AUP signature request message for the account {}. AUP signing URL: {}",
        account.getUuid(), aupUrl);

    return notification;
  }

  @Override
  public IamEmailNotification createAccountSuspendedMessage(IamAccount account) {
    String recipient = account.getUserInfo().getName();

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(ORGANISATION_NAME, organisationName);

    String subject = "Account suspended";

    IamEmailNotification notification = createMessage("accountSuspended.ftl", model,
        IamNotificationType.ACCOUNT_SUSPENDED, subject, asList(account.getUserInfo().getEmail()));

    LOG.debug("Created suspension message for the account {}", account.getUuid());

    return notification;
  }

  @Override
  public IamEmailNotification createAccountLockedMessage(IamAccount account, Duration duration) {
    String recipient = account.getUserInfo().getName();

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(ORGANISATION_NAME, organisationName);
    model.put("durationInMinutes", duration.toMinutes());
    model.put(
        "hasLocalPassword", account.getPassword() != null && !account.getPassword().isEmpty());

    String subject = "Account temporarily locked";

    IamEmailNotification notification =
        createMessage(
            "accountLocked.ftl",
            model,
            IamNotificationType.ACCOUNT_LOCKED,
            subject,
            asList(account.getUserInfo().getEmail()));

    LOG.debug("Created account locked message for the account {}", account.getUuid());

    return notification;
    }

  public IamEmailNotification createPendingSuspensionAccountsMessage(List<IamAccount> accounts,
      long suspensionGracePeriodDays) {
    Map<String, Object> model = new HashMap<>();
    model.put("accounts", buildPendingSuspensionDigestEntries(accounts,
        suspensionGracePeriodDays, clock));
    model.put("suspensionGracePeriodDays", suspensionGracePeriodDays);
    model.put(ORGANISATION_NAME, organisationName);

    String subject = properties.getSubject().getOrDefault("pendingSuspension",
        "Users pending account suspension");

    return createMessage("pendingSuspensionAccounts.ftl", model,
        IamNotificationType.ACCOUNT_PENDING_SUSPENSION, subject,
        adminNotificationDeliveryStrategy.resolveAdminEmailAddresses());
  }

  public static List<Map<String, Object>> buildPendingSuspensionDigestEntries(
      List<IamAccount> accounts, long suspensionGracePeriodDays, Clock clock) {
    DateTimeFormatter dateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");
    
    return accounts.stream().map(account -> {
      LocalDateTime expirationDateTime = account.getEndTime().toInstant().atZone(ZoneId.of("UTC"))
        .toLocalDateTime();
      // The lifecycle handler suspends an account at the first run whose UTC midnight is past the
      // end of the grace period, so the effective suspension is the first midnight after it
      LocalDateTime suspensionDateTime = expirationDateTime.plusDays(suspensionGracePeriodDays)
        .truncatedTo(ChronoUnit.DAYS)
        .plusDays(1);
      LocalDateTime now = clock.instant().atZone(ZoneId.of("UTC")).toLocalDateTime();
      boolean gracePeriodElapsed = !now.isBefore(suspensionDateTime);

      long days = ChronoUnit.DAYS.between(now, suspensionDateTime);
      long hours = ChronoUnit.HOURS.between(now, suspensionDateTime) % 24;
      long minutes = ChronoUnit.MINUTES.between(now, suspensionDateTime) % 60;
      
      Map<String, Object> entry = new HashMap<>();
      entry.put("account", account);
      entry.put("expirationDateTime", expirationDateTime.format(dateTimeFormatter));
      entry.put("suspensionDateTime", suspensionDateTime.format(dateTimeFormatter));
      entry.put("gracePeriodElapsed", gracePeriodElapsed);
      entry.put("daysLeft", days);
      entry.put("hoursLeft", hours);
      entry.put("minutesLeft", minutes);
      return entry;
    }).collect(Collectors.toList());
  }

  @Override
  public IamEmailNotification createAccountRestoredMessage(IamAccount account) {
    String recipient = account.getUserInfo().getName();

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(ORGANISATION_NAME, organisationName);

    String subject = "Account restored";

    IamEmailNotification notification = createMessage("accountRestored.ftl", model,
        IamNotificationType.ACCOUNT_RESTORED, subject, asList(account.getUserInfo().getEmail()));

    LOG.debug("Created restoration message for the account {}", account.getUuid());

    return notification;

  }

  @Override
  public IamEmailNotification createSetAsServiceAccountMessage(IamAccount account) {
    String recipient = account.getUserInfo().getName();

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(ORGANISATION_NAME, organisationName);

    String subject = "Account set as service account";

    IamEmailNotification notification = createMessage("accountSetAsServiceAccount.ftl", model,
        IamNotificationType.SET_SERVICE_ACCOUNT, subject, asList(account.getUserInfo().getEmail()));

    LOG.debug("Created set as service account message for the account {}", account.getUuid());

    return notification;

  }

  @Override
  public IamEmailNotification createRevokeServiceAccountMessage(IamAccount account) {
    String recipient = account.getUserInfo().getName();

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(ORGANISATION_NAME, organisationName);

    String subject = "Account's service account status revoked";

    IamEmailNotification notification = createMessage("accountRevokeServiceAccount.ftl", model,
        IamNotificationType.REVOKE_SERVICE_ACCOUNT, subject,
        asList(account.getUserInfo().getEmail()));

    LOG.debug("Created service account revoke message for the account {}", account.getUuid());

    return notification;

  }

  @Override
  public IamEmailNotification createMfaEnableMessage(IamAccount account) {
    String recipient = account.getUserInfo().getName();

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(ORGANISATION_NAME, organisationName);

    String subject = "Multi-factor authentication (MFA) enabled";

    IamEmailNotification notification = createMessage("mfaEnable.ftl", model,
        IamNotificationType.MFA_ENABLE, subject, asList(account.getUserInfo().getEmail()));

    LOG.debug("Created Multi-factor authentication (MFA) enabled message for the account {}",
        account.getUuid());

    return notification;
  }

  @Override
  public IamEmailNotification createMfaDisableMessage(IamAccount account) {
    String recipient = account.getUserInfo().getName();

    Map<String, Object> model = new HashMap<>();
    model.put(RECIPIENT_FIELD, recipient);
    model.put(ORGANISATION_NAME, organisationName);

    String subject = "Multi-factor authentication (MFA) disabled";

    IamEmailNotification notification = createMessage("mfaDisable.ftl", model,
        IamNotificationType.MFA_DISABLE, subject, asList(account.getUserInfo().getEmail()));

    LOG.debug("Created Multi-factor authentication (MFA) disabled message for the account {}",
        account.getUuid());

    return notification;
  }

  private Map<String, Object> generateCertificateModel(String name, String username, String email,
      String organisationName, String subjectDn, String issuerDn) {
    Map<String, Object> model = new HashMap<>();
    model.put("name", name);
    model.put(USERNAME_FIELD, username);
    model.put("email", email);
    model.put(ORGANISATION_NAME, organisationName);
    model.put("subjectDn", subjectDn);
    model.put("issuerDn", issuerDn);

    return model;
  }

  protected IamEmailNotification createMessage(String templateName, Map<String, Object> model,
      IamNotificationType messageType, String subject, List<String> receiverAddress) {

    try {
      String formattedSubject = String.format("%s %s", properties.getSubjectPrefix(), subject);
      Template template = freeMarkerConfiguration.getTemplate(templateName);
      String body = FreeMarkerTemplateUtils.processTemplateIntoString(template, model);

      IamEmailNotification message = new IamEmailNotification();

      message.setUuid(UUID.randomUUID().toString());
      message.setType(messageType);
      message.setSubject(formattedSubject);
      message.setBody(body);
      message.setCreationTime(Date.from(clock.instant()));
      message.setDeliveryStatus(IamDeliveryStatus.PENDING);
      message.setReceivers(receiverAddress.stream()
        .map(a -> IamNotificationReceiver.forAddress(message, a))
        .collect(Collectors.toList()));

      return message;
    } catch (IOException | TemplateException e) {
      LOG.error("Exception encountered when attempting to create message: {}", e.toString());
      return null;
    }
  }

  @Override
  public IamEmailNotification createLinkedCertificateMessage(IamAccount account,
      IamX509Certificate x509Credential) {

    String subject = "New X.509 certificate linked";
    Map<String, Object> model = getObjectForCertificateMessage(account, x509Credential);

    IamEmailNotification notification =
        createMessage("linkedCertificate.ftl", model, IamNotificationType.CERTIFICATE_LINK, subject,
            adminNotificationDeliveryStrategy.resolveAdminEmailAddresses());

    LOG.debug("Linked a x509 certificate to the account {}", account.getUuid());

    return notification;
  }

  @Override
  public IamEmailNotification createUnlinkedCertificateMessage(IamAccount account,
      IamX509Certificate x509Credential) {

    String subject = "Unlinked X.509 certificate";
    Map<String, Object> model = getObjectForCertificateMessage(account, x509Credential);

    IamEmailNotification notification =
        createMessage("unLinkedCertificate.ftl", model, IamNotificationType.CERTIFICATE_LINK,
            subject, adminNotificationDeliveryStrategy.resolveAdminEmailAddresses());

    LOG.debug("Unlinked a x509 certificate from the account {}", account.getUuid());

    return notification;
  }

  private Map<String, Object> getObjectForCertificateMessage(IamAccount a, IamX509Certificate c) {

    return generateCertificateModel(a.getUserInfo().getName(), a.getUsername(),
        a.getUserInfo().getEmail(), organisationName, c.getSubjectDn(), c.getIssuerDn());
  }
}
