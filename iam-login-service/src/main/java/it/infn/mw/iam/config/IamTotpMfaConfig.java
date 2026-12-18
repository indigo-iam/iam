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
package it.infn.mw.iam.config;

import static it.infn.mw.iam.authn.multi_factor_authentication.MfaVerifyController.MFA_VERIFY_URL;

import java.time.Clock;
import java.util.Arrays;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;

import it.infn.mw.iam.authn.multi_factor_authentication.totp.IamTotpQrGenerator;
import it.infn.mw.iam.authn.multi_factor_authentication.totp.IamTotpSecretGenerator;
import it.infn.mw.iam.authn.multi_factor_authentication.totp.IamTotpCodeVerifier;
import it.infn.mw.iam.api.account.AccountUtils;
import it.infn.mw.iam.api.account.multi_factor_authentication.IamTotpMfaService;
import it.infn.mw.iam.authn.multi_factor_authentication.MultiFactorTotpCheckProvider;
import it.infn.mw.iam.authn.multi_factor_authentication.MultiFactorVerificationFilter;
import it.infn.mw.iam.authn.multi_factor_authentication.MultiFactorVerificationSuccessHandler;
import it.infn.mw.iam.core.user.IamAccountService;
import it.infn.mw.iam.service.aup.AUPSignatureCheckService;

/**
 * Beans for handling TOTP MFA functionality
 */
@Configuration
public class IamTotpMfaConfig {

  @Value("${iam.baseUrl}")
  private String iamBaseUrl;

  @Autowired
  private IamAccountService accountService;

  @Autowired
  private AUPSignatureCheckService aupSignatureCheckService;

  @Autowired
  private AccountUtils accountUtils;

  @Autowired
  private IamProperties iamProperties;

  /**
   * Responsible for generating new TOTP secrets
   * 
   * @return IamTotpSecretGenerator
   */
  @Bean
  @Qualifier("secretGenerator")
  IamTotpSecretGenerator secretGenerator() {
    return new IamTotpSecretGenerator();
  }


  /**
   * Responsible for generating QR code data URI strings from given input parameters, e.g. TOTP
   * secret, issuer, etc.
   * 
   * @return IamTotpQrGenerator
   */
  @Bean
  @Qualifier("qrGenerator")
  IamTotpQrGenerator qrGenerator() {
    return new IamTotpQrGenerator();
  }


  /**
   * Generates a TOTP from an MFA secret and verifies a user-provided TOTP matches it
   * 
   * @return IamTotpCodeVerifier
   */
  @Bean
  @Qualifier("codeVerifier")
  IamTotpCodeVerifier codeVerifier(Clock clock) {
    return new IamTotpCodeVerifier(clock);
  }

  @Bean(name = "multiFactorVerificationFilter")
  MultiFactorVerificationFilter multiFactorVerificationFilter(
      @Qualifier("multiFactorVerificationAuthenticationManager") AuthenticationManager authenticationManager,
      Clock clock) {

    return new MultiFactorVerificationFilter(authenticationManager, successHandler(clock),
        failureHandler());
  }

  /**
   * Authentication manager for the MFA verification process
   * 
   * @param totpCheckProvider checks a provided TOTP
   * @return a new provider manager
   */
  @Bean(name = "multiFactorVerificationAuthenticationManager")
  AuthenticationManager authenticationManager(MultiFactorTotpCheckProvider totpCheckProvider) {
    return new ProviderManager(Arrays.asList(totpCheckProvider));
  }

  public AuthenticationSuccessHandler successHandler(Clock clock) {
    return new MultiFactorVerificationSuccessHandler(clock, accountUtils, aupSignatureCheckService,
        accountService, iamBaseUrl, iamProperties.getDashboard());
  }

  /**
   * If we can't verify the user in step-up authentication, redirect back to the /verify endpoint
   * with an error param
   * 
   * @return failure handler to redirect to /verify endpoint
   */
  public AuthenticationFailureHandler failureHandler() {
    return new SimpleUrlAuthenticationFailureHandler(MFA_VERIFY_URL + "?error=failure");
  }

  @Bean
  MultiFactorTotpCheckProvider totpCheckProvider(IamTotpMfaService totpMfaService) {
    return new MultiFactorTotpCheckProvider(accountService, totpMfaService);
  }
}
