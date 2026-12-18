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
package it.infn.mw.iam.test.api.account.search;

import static it.infn.mw.iam.api.account.search.AbstractSearchController.MAX_ITEMS_PER_PAGE;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Collections;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;

import it.infn.mw.iam.api.account.search.AbstractSearchController;
import it.infn.mw.iam.api.common.PagedResourceService;
import it.infn.mw.iam.api.scim.converter.Converter;

@ExtendWith(MockitoExtension.class)
class AbstractSearchControllerTests {

  @Mock
  private PagedResourceService<String> service;

  @Mock
  private Converter<String, String> converter;

  private AbstractSearchController<String, String> controller;

  @BeforeEach
  void setup() {
    controller = new AbstractSearchController<String, String>(service, converter) {
      @Override
      protected Sort getSort(String sortBy, String sortDirection) {
        return Sort.unsorted();
      }
    };
  }

  @Test
  void requestedCountAboveMaxIsCappedWhenCallingService() {

    Page<String> page = new PageImpl<>(Collections.emptyList());
    when(service.getPage(any())).thenReturn(page);

    controller.getResources(1, MAX_ITEMS_PER_PAGE + 1, null, Collections.emptySet(), "name",
        "asc");

    ArgumentCaptor<Pageable> pageableCaptor = ArgumentCaptor.forClass(Pageable.class);
    verify(service).getPage(pageableCaptor.capture());

    assertThat(pageableCaptor.getValue().getPageSize(), equalTo(MAX_ITEMS_PER_PAGE));
  }
}
