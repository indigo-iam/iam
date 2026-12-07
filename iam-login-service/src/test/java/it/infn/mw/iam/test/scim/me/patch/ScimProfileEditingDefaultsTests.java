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
package it.infn.mw.iam.test.scim.me.patch;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.annotation.Transactional;

import com.fasterxml.jackson.databind.ObjectMapper;

import it.infn.mw.iam.IamLoginService;
import it.infn.mw.iam.api.scim.model.ScimPatchOperation.ScimPatchOperationType;
import it.infn.mw.iam.api.scim.model.ScimUser;
import it.infn.mw.iam.persistence.repository.IamAccountRepository;
import it.infn.mw.iam.test.core.CoreControllerTestSupport;
import it.infn.mw.iam.test.scim.ScimRestUtilsMvc;

@SpringBootTest(
    classes = {IamLoginService.class, CoreControllerTestSupport.class, ScimRestUtilsMvc.class})
@AutoConfigureMockMvc
@Transactional
@WithMockUser(username = "test_104", roles = "USER")
class ScimProfileEditingDefaultsTests {

  @Autowired
  private ScimRestUtilsMvc scim;

  @Autowired
  private IamAccountRepository accounts;

  @Autowired
  private MockMvc mvc;

  @Autowired
  private ObjectMapper mapper;

  private ScimUser before;

  @BeforeEach
  void setUpProfile() throws Exception {
    accounts.findByUsername(scim.getMe().getUserName())
      .orElseThrow()
      .getUserInfo()
      .setPicture("https://example.org/original.png");
    before = scim.getMe();
  }

  @ParameterizedTest
  @CsvSource({"Me,add", "Me,replace", "Users,add", "Users,replace"})
  void cannotChangeEmail(String endpoint, ScimPatchOperationType operation) throws Exception {
    ScimUser update = ScimUser.builder().buildEmail("new-address@example.org").build();
    patch(endpoint, operation, update).andExpect(status().isBadRequest())
      .andExpect(jsonPath("$.detail").value("Replace user email not supported"));
    assertProfileUnchanged();
  }

  @ParameterizedTest
  @CsvSource({"Me,add", "Me,replace", "Me,remove", "Users,add", "Users,replace", "Users,remove"})
  void cannotChangePicture(String endpoint, ScimPatchOperationType operation) throws Exception {
    boolean removing = operation == ScimPatchOperationType.remove;
    ScimUser update = removing ? ScimUser.builder().addPhoto(before.getPhotos().get(0)).build()
        : ScimUser.builder().buildPhoto("https://example.org/new.png").build();
    patch(endpoint, operation, update).andExpect(status().isBadRequest())
      .andExpect(
          jsonPath("$.detail").value(removing ? "The picture for a user was removed not supported"
              : "Replace user picture not supported"));
    assertProfileUnchanged();
  }

  @ParameterizedTest
  @EnumSource(value = ScimPatchOperationType.class, names = {"add", "replace"})
  @WithMockUser(username = "admin", roles = "USER")
  void adminCanEditOwnEmailAndPicture(ScimPatchOperationType operation) throws Exception {
    ScimUser update = ScimUser.builder()
      .buildEmail("new-address@example.org")
      .buildPhoto("https://example.org/new.png")
      .build();
    scim.patchMe(operation, update).andExpect(status().isNoContent());

    ScimUser after = scim.getMe();
    assertEquals("new-address@example.org", after.getEmails().get(0).getValue());
    assertEquals("https://example.org/new.png", after.getPhotos().get(0).getValue());
  }

  @Test
  @WithMockUser(username = "admin", roles = "USER")
  void adminCanRemoveOwnPicture() throws Exception {
    ScimUser update = ScimUser.builder().addPhoto(before.getPhotos().get(0)).build();
    scim.patchMe(ScimPatchOperationType.remove, update).andExpect(status().isNoContent());
    assertFalse(scim.getMe().hasPhotos());
  }

  @Test
  void cannotReplaceOwnUserResource() throws Exception {
    ScimUser replacement = ScimUser.builder()
      .userName(before.getUserName())
      .name(before.getName())
      .buildEmail("new-address@example.org")
      .buildPhoto("https://example.org/new.png")
      .build();
    mvc.perform(put("/scim/Users/{id}", before.getId()).with(csrf())
      .contentType("application/scim+json")
      .content(mapper.writeValueAsBytes(replacement))).andExpect(status().isForbidden());
    assertProfileUnchanged();
  }

  private ResultActions patch(String endpoint, ScimPatchOperationType operation, ScimUser update)
      throws Exception {
    return endpoint.equals("Me") ? scim.patchMe(operation, update)
        : scim.patchUser(before.getId(), operation, update);
  }

  private void assertProfileUnchanged() throws Exception {
    ScimUser after = scim.getMe();
    assertEquals(before.getEmails(), after.getEmails());
    assertEquals(before.getPhotos(), after.getPhotos());
  }
}
