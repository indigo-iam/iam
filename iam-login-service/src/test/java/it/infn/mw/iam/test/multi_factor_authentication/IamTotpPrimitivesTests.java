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
package it.infn.mw.iam.test.multi_factor_authentication;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.Test;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import it.infn.mw.iam.authn.multi_factor_authentication.totp.IamTotpCodeVerifier;
import it.infn.mw.iam.authn.multi_factor_authentication.totp.IamTotpSecretGenerator;
import it.infn.mw.iam.authn.multi_factor_authentication.totp.IamTotpQrGenerator;

class IamTotpPrimitivesTests {

  private static final String SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

  @Test
  void rfc6238Sha1VectorsReducedToSixDigits() {
    long[] times = {59L, 1111111109L, 1111111111L, 1234567890L, 2000000000L, 20000000000L};
    String[] codes = {"287082", "081804", "050471", "005924", "279037", "353130"};
    for (int i = 0; i < times.length; i++) {
      assertEquals(codes[i], IamTotpCodeVerifier.generateCode(SECRET, times[i] / 30));
    }
  }

  @Test
  void verifiesAdjacentTimeStepsOnly() {
    IamTotpCodeVerifier verifier =
        new IamTotpCodeVerifier(Clock.fixed(Instant.ofEpochSecond(3000), ZoneOffset.UTC));
    for (long step = 99; step <= 101; step++) {
      assertTrue(verifier.isValidCode(SECRET, IamTotpCodeVerifier.generateCode(SECRET, step)));
    }
    assertFalse(verifier.isValidCode(SECRET, IamTotpCodeVerifier.generateCode(SECRET, 98)));
    assertFalse(verifier.isValidCode(SECRET, IamTotpCodeVerifier.generateCode(SECRET, 102)));
    assertFalse(verifier.isValidCode(SECRET, null));
    assertFalse(verifier.isValidCode(SECRET, "12345"));
    assertFalse(verifier.isValidCode("invalid!", "123456"));
    assertFalse(verifier.isValidCode(null, "123456"));
  }

  @Test
  void generatesCompatibleSecrets() {
    IamTotpSecretGenerator generator = new IamTotpSecretGenerator();
    String secret = generator.generate();
    assertTrue(secret.matches("[A-Z2-7]{32}"));
    assertNotEquals(secret, generator.generate());
  }

  @Test
  void qrContainsProvisioningUri() throws Exception {
    byte[] png =
        new IamTotpQrGenerator().generate(SECRET, "alice@example.org", "INDIGO IAM - Test");
    var image = ImageIO.read(new ByteArrayInputStream(png));
    int width = image.getWidth();
    int height = image.getHeight();
    int[] pixels = image.getRGB(0, 0, width, height, null, 0, width);
    var bitmap =
        new BinaryBitmap(new HybridBinarizer(new RGBLuminanceSource(width, height, pixels)));
    assertEquals(
        "otpauth://totp/INDIGO%20IAM%20-%20Test:alice%40example.org?secret=" + SECRET
            + "&issuer=INDIGO%20IAM%20-%20Test&algorithm=SHA1&digits=6&period=30",
        new QRCodeReader().decode(bitmap).getText());
  }
}
