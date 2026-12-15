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
package it.infn.mw.iam.core.lifecycle;

import java.util.ArrayList;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.domain.Sort.Direction;
import org.springframework.stereotype.Component;

import net.javacrumbs.shedlock.spring.annotation.SchedulerLock;

import it.infn.mw.iam.persistence.model.IamAccount;
import it.infn.mw.iam.persistence.repository.IamAccountRepository;

@Component
public class PendingSuspensionNotificationTask implements Runnable {

  public static final Logger LOG = LoggerFactory.getLogger(PendingSuspensionNotificationTask.class);

  private final IamAccountRepository accountRepo;
  private final PendingSuspensionDigestService digestService;

  public PendingSuspensionNotificationTask(IamAccountRepository accountRepo,
      PendingSuspensionDigestService digestService) {
    this.accountRepo = accountRepo;
    this.digestService = digestService;
  }

  public void createPendingSuspensionDigest() {

    List<IamAccount> accountsPendingSuspension = new ArrayList<>();
    Pageable pageRequest =
        PageRequest.of(0, ExpiredAccountsHandler.PAGE_SIZE,
            Sort.by(Direction.ASC, "endTime", "id"));

    while (true) {
      Page<IamAccount> expiredAccountsPage =
          accountRepo.findByLabelNameAndValue(
              ExpiredAccountsHandler.LIFECYCLE_STATUS_LABEL,
              ExpiredAccountsHandler.AccountLifecycleStatus.PENDING_SUSPENSION.name(),
              pageRequest);

      if (expiredAccountsPage.hasContent()) {
        accountsPendingSuspension.addAll(expiredAccountsPage.getContent());
      }

      if (!expiredAccountsPage.hasNext()) {
        break;
      }

      pageRequest = expiredAccountsPage.nextPageable();
    }

    digestService.replacePendingDigests(accountsPendingSuspension);
  }

  @Override
  @SchedulerLock(name = "pendingSuspensionDigest",
      lockAtMostFor = "${lifecycle.account.lock-at-most-for:PT2H}", lockAtLeastFor = "PT1M")
  public void run() {
    createPendingSuspensionDigest();
  }
}
