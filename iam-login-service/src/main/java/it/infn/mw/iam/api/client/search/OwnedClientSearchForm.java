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
package it.infn.mw.iam.api.client.search;

import javax.validation.constraints.NotNull;
import javax.validation.constraints.Size;

import it.infn.mw.iam.api.common.form.PaginatedRequestForm;
import it.infn.mw.iam.persistence.repository.client.ClientSpecs.SearchType;

public class OwnedClientSearchForm extends PaginatedRequestForm {

  @NotNull
  private SearchType searchType = SearchType.name;

  @Size(max = 256)
  private String search;

  public SearchType getSearchType() {
    return searchType;
  }

  public void setSearchType(SearchType searchType) {
    this.searchType = searchType;
  }

  public String getSearch() {
    return search;
  }

  public void setSearch(String search) {
    this.search = search;
  }
}
