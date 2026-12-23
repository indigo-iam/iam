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
package it.infn.mw.iam.persistence.model.converter;

import javax.persistence.AttributeConverter;
import javax.persistence.Converter;

import it.infn.mw.iam.persistence.model.ApplicationType;

@Converter
public class ApplicationTypeStringConverter implements AttributeConverter<ApplicationType, String> {

  @Override
  public String convertToDatabaseColumn(ApplicationType type) {
    return type == null ? null : type.getValue();
  }

  @Override
  public ApplicationType convertToEntityAttribute(String value) {
    // Unrecognized legacy values must never enable dynamic loopback ports.
    if (value == null) {
      return ApplicationType.WEB;
    }
    try {
      return ApplicationType.fromValue(value);
    } catch (IllegalArgumentException ex) {
      return ApplicationType.WEB;
    }
  }
}
