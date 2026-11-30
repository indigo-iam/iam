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
package it.infn.mw.iam.authn.multi_factor_authentication.totp;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.apache.commons.codec.binary.Base32;

public class IamTotpCodeVerifier {

  private final Clock clock;

  public IamTotpCodeVerifier(Clock clock) {
    this.clock = clock;
  }

  public boolean isValidCode(String secret, String code) {
    if (secret == null || !secret.matches("[A-Za-z2-7]+={0,6}") || code == null
        || !code.matches("[0-9]{6}")) {
      return false;
    }
    long step = Math.floorDiv(clock.instant().getEpochSecond(), 30);
    boolean valid = false;
    for (int offset = -1; offset <= 1; offset++) {
      if (step + offset >= 0) {
        try {
          valid |= MessageDigest.isEqual(
              generateCode(secret, step + offset).getBytes(StandardCharsets.US_ASCII),
              code.getBytes(StandardCharsets.US_ASCII));
        } catch (IllegalArgumentException e) {
          return false;
        }
      }
    }
    return valid;
  }

  public static String generateCode(String secret, long step) {
    byte[] key = new Base32().decode(secret);
    if (key.length == 0 || step < 0) {
      throw new IllegalArgumentException("Invalid TOTP key or time step");
    }
    try {
      Mac mac = Mac.getInstance("HmacSHA1");
      mac.init(new SecretKeySpec(key, "HmacSHA1"));
      byte[] hash = mac.doFinal(ByteBuffer.allocate(Long.BYTES).putLong(step).array());
      int offset = hash[hash.length - 1] & 0x0f;
      int binary = ByteBuffer.wrap(hash, offset, Integer.BYTES).getInt() & 0x7fffffff;
      return String.format(Locale.ROOT, "%06d", binary % 1000000);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("Cannot generate TOTP", e);
    }
  }
}
