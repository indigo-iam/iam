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
package it.infn.mw.iam.service.aup;

import static it.infn.mw.iam.util.LogUtils.sanitizeForLogging;

import static java.util.Objects.isNull;

import java.time.Clock;
import java.time.Duration;
import java.util.Date;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import it.infn.mw.iam.persistence.model.IamAccount;
import it.infn.mw.iam.persistence.model.IamAup;
import it.infn.mw.iam.persistence.repository.IamAupRepository;
import it.infn.mw.iam.persistence.repository.IamAupSignatureRepository;

@Service
public class DefaultAupSignatureCheckService implements AUPSignatureCheckService {

  public static final Logger LOG = LoggerFactory.getLogger(DefaultAupSignatureCheckService.class);

  final IamAupRepository aupRepo;
  final IamAupSignatureRepository signatureRepo;
  final Clock clock;

  public DefaultAupSignatureCheckService(Clock clock, IamAupRepository aupRepo,
      IamAupSignatureRepository signatureRepo) {

    this.clock = clock;
    this.aupRepo = aupRepo;
    this.signatureRepo = signatureRepo;
  }

  @Override
  public boolean needsAupSignature(IamAccount account) {

    Optional<IamAup> aup = aupRepo.findDefaultAup();

    Date now = Date.from(clock.instant());

    if (!aup.isPresent()) {
      if (LOG.isDebugEnabled()) {
        LOG.debug("AUP signature not needed for account '{}': AUP is not defined",
            sanitizeForLogging(account.getUsername()));
      }
      return false;
    }

    if (account.isServiceAccount()) {
      if (LOG.isDebugEnabled()) {
        LOG.debug("AUP signature not needed for account '{}': Account is a service account",
            sanitizeForLogging(account.getUsername()));
      }
      return false;
    }

    if (isNull(account.getAupSignature())) {
      if (LOG.isDebugEnabled()) {
        LOG.debug("AUP signature needed for account '{}': no signature record found for user",
            sanitizeForLogging(account.getUsername()));
      }
      return true;
    }

    Date signatureTime = account.getAupSignature().getSignatureTime();
    Date aupLastModifiedTime = aup.get().getLastUpdateTime();
    Long signatureValidityInDays = aup.get().getSignatureValidityInDays();

    if (signatureTime.compareTo(aupLastModifiedTime) > 0) {

      if (signatureValidityInDays > 0) {

        Date signatureValidTime = Date.from(signatureTime.toInstant().plus(Duration.ofDays(signatureValidityInDays)));

        // The signature was on the last version of the AUP
        boolean signatureNeeded = now.compareTo(signatureValidTime) > 0;
        String signatureNeededString = (signatureNeeded ? "needed" : "not needed");
        if (LOG.isDebugEnabled()) {
          LOG.debug(
              "AUP signature {} for account '{}': Now '{}' AUP signature time '{}', AUP signature end of validity '{}'",
              signatureNeededString, sanitizeForLogging(account.getUsername()), now, signatureTime,
              signatureValidTime);
        }
        return signatureNeeded;
      }

      return false;
    }

    // The signature is needed anyway since it was done before the last changes to the AUP
    if (LOG.isDebugEnabled()) {
      LOG.debug(
          "AUP signature needed for account '{}': AUP signature time '{}', AUP last modified time '{}'",
          sanitizeForLogging(account.getUsername()), signatureTime, aupLastModifiedTime);
    }

    return true;
  }

}
