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

import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import javax.imageio.ImageIO;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.WriterException;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;

public class IamTotpQrGenerator {

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
  }

  public byte[] generate(String secret, String username, String issuer)
      throws IamQrGenerationException {
    String uri = "otpauth://totp/" + encode(issuer) + ":" + encode(username) + "?secret="
        + encode(secret) + "&issuer=" + encode(issuer) + "&algorithm=SHA1&digits=6&period=30";
    try {
      BitMatrix matrix = new QRCodeWriter().encode(uri, BarcodeFormat.QR_CODE, 350, 350);
      BufferedImage image =
          new BufferedImage(matrix.getWidth(), matrix.getHeight(), BufferedImage.TYPE_BYTE_BINARY);
      for (int y = 0; y < matrix.getHeight(); y++) {
        for (int x = 0; x < matrix.getWidth(); x++) {
          image.setRGB(x, y, matrix.get(x, y) ? 0xff000000 : 0xffffffff);
        }
      }
      ByteArrayOutputStream output = new ByteArrayOutputStream();
      try (MemoryCacheImageOutputStream stream = new MemoryCacheImageOutputStream(output)) {
        if (!ImageIO.write(image, "PNG", stream)) {
          throw new IOException("PNG writer unavailable");
        }
      }
      return output.toByteArray();
    } catch (WriterException | IOException | IllegalArgumentException e) {
      throw new IamQrGenerationException("Cannot generate TOTP QR code", e);
    }
  }
}
