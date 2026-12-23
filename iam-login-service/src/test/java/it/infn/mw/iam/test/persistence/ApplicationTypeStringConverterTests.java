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
package it.infn.mw.iam.test.persistence;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import it.infn.mw.iam.persistence.model.ApplicationType;
import it.infn.mw.iam.persistence.model.converter.ApplicationTypeStringConverter;

class ApplicationTypeStringConverterTests {

  private final ApplicationTypeStringConverter converter = new ApplicationTypeStringConverter();

  @Test
  void storesLowercaseAndReadsLegacyValues() {
    assertEquals("web", converter.convertToDatabaseColumn(ApplicationType.WEB));
    assertEquals("native", converter.convertToDatabaseColumn(ApplicationType.NATIVE));
    assertEquals(ApplicationType.NATIVE, converter.convertToEntityAttribute("NATIVE"));
    assertEquals(ApplicationType.NATIVE, converter.convertToEntityAttribute("Native"));
    assertEquals(ApplicationType.WEB, converter.convertToEntityAttribute("WEB"));
    assertEquals(ApplicationType.WEB, converter.convertToEntityAttribute(null));
    assertEquals(ApplicationType.WEB, converter.convertToEntityAttribute("legacy"));
    assertThrows(IllegalArgumentException.class, () -> ApplicationType.fromValue("legacy"));
  }
}
