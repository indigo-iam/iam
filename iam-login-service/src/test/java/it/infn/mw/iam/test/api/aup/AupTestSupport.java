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
package it.infn.mw.iam.test.api.aup;

import java.util.Date;

import it.infn.mw.iam.persistence.model.IamAup;
import it.infn.mw.iam.test.util.TokenGetterUtils;

public class AupTestSupport extends TokenGetterUtils {

  public static final String DEFAULT_AUP_NAME = "default-aup";
  public static final String DEFAULT_AUP_URL = "http://default.aup.url/";
  public static final String DEFAULT_AUP_DESC = "default-aup-desc";

  public static final String ANALYSIS_GROUP_UUID = "6a384bcd-d4b3-4b7f-a2fe-7d897ada0dd1";
  public static final String TEST_001_GROUP_UUID = "c617d586-54e6-411d-8e38-649677980001";

  public IamAup buildDefaultAup(Date now) {
    IamAup aup = new IamAup();

    aup.setName(DEFAULT_AUP_NAME);
    aup.setUrl(DEFAULT_AUP_URL);
    aup.setDescription(DEFAULT_AUP_DESC);
    aup.setCreationTime(now);
    aup.setLastUpdateTime(now);
    aup.setSignatureValidityInDays(365L);
    aup.setAupRemindersInDays("30,15,1");

    return aup;
  }

}
