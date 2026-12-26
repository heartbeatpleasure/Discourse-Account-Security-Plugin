import Component from "@glimmer/component";
import { service } from "@ember/service";
import getURL from "discourse/lib/get-url";
import { i18n } from "discourse-i18n";

export default class AccountSecurityStaffHint extends Component {
  @service currentUser;

  get visible() {
    return (this.currentUser?.admin || this.currentUser?.moderator) &&
      ["network", "corroborated"].includes(this.args.hint?.kind);
  }

  get networkOnly() {
    return this.args.hint?.kind === "network";
  }

  get pairUrl() {
    const id = this.args.hint?.pair_id;
    if (this.currentUser?.admin && Number.isSafeInteger(id) && id > 0) {
      return getURL("/admin/plugins/account-security-correlations?pair_id=" + id);
    }
    return null;
  }

  <template>
    {{#if this.visible}}
      <aside class="as-staff-hint" aria-label={{i18n "admin.account_security.staff_hint.label"}}>
        <strong>
          {{#if this.networkOnly}}
            {{i18n "admin.account_security.staff_hint.network_title"}}
          {{else}}
            {{i18n "admin.account_security.staff_hint.strong_title"}}
          {{/if}}
        </strong>
        <span>
          {{#if this.networkOnly}}
            {{i18n "admin.account_security.staff_hint.network_body"}}
          {{else}}
            {{i18n "admin.account_security.staff_hint.strong_body"}}
          {{/if}}
        </span>
        {{#if this.pairUrl}}
          <a href={{this.pairUrl}}>{{i18n "admin.account_security.staff_hint.inspect"}}</a>
        {{else}}
          <span>{{i18n "admin.account_security.staff_hint.refer"}}</span>
        {{/if}}
      </aside>
    {{/if}}
  </template>
}
