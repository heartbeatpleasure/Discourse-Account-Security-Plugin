import { action } from "@ember/object";
import { tracked } from "@glimmer/tracking";
import Component from "@glimmer/component";
import { on } from "@ember/modifier";
import { ajax } from "discourse/lib/ajax";
import { popupAjaxError } from "discourse/lib/ajax-error";
import { i18n } from "discourse-i18n";

export default class AccountSecurityNetwork extends Component {
  @tracked busy = false;
  @tracked saved = null;

  get label() {
    const kind = this.saved || this.args.detail.network_kind;
    return kind ? i18n(`admin.account_security.correlations.networks.${kind}`) : null;
  }

  @action
  async save(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const ip = this.args.detail.ip_address;
    if (this.busy || !window.confirm(i18n("admin.account_security.correlations.network_confirm", { ip }))) {
      return;
    }
    this.busy = true;
    try {
      await ajax("/admin/plugins/account-security/correlations/networks.json", {
        type: "POST",
        data: {
          ip_address: ip,
          kind: form.get("kind"),
          days: form.get("days"),
          description: form.get("description"),
          confirmed: true,
        },
      });
      this.saved = form.get("kind");
      this.args.controller.networkChanged();
    } catch (error) {
      popupAjaxError(error);
    } finally {
      this.busy = false;
    }
  }

  <template>
    {{#if @detail.public}}
      {{#if this.label}}
        <span class="as-correlation__badge">{{this.label}}</span>
        {{#if this.saved}}<p role="status">{{i18n "admin.account_security.correlations.network_saved"}}</p>{{/if}}
      {{else}}
        {{#unless @detail.trusted}}
          <details class="as-net-action">
            <summary>{{i18n "admin.account_security.correlations.network_action"}}</summary>
            <form {{on "submit" this.save}}>
              <p class="as-correlation__muted">{{i18n "admin.account_security.correlations.network_hint"}}</p>
              <label>{{i18n "admin.account_security.correlations.network_type"}}
                <select name="kind">
                  <option value="vpn">{{i18n "admin.account_security.correlations.networks.vpn"}}</option>
                  <option value="corporate">{{i18n "admin.account_security.correlations.networks.corporate"}}</option>
                  <option value="public_wifi">{{i18n "admin.account_security.correlations.networks.public_wifi"}}</option>
                  <option value="carrier">{{i18n "admin.account_security.correlations.networks.carrier"}}</option>
                  <option value="proxy">{{i18n "admin.account_security.correlations.networks.proxy"}}</option>
                </select>
              </label>
              <label>{{i18n "admin.account_security.correlations.network_duration"}}
                <select name="days">
                  <option value="90">90</option><option value="30">30</option>
                  <option value="180">180</option><option value="365">365</option>
                </select>
              </label>
              <label>{{i18n "admin.account_security.correlations.network_note"}}
                <input type="text" name="description" maxlength="240" required />
              </label>
              <button type="submit" class="btn btn-primary" disabled={{this.busy}}>{{i18n "admin.account_security.correlations.network_save"}}</button>
            </form>
          </details>
        {{/unless}}
      {{/if}}
    {{/if}}
  </template>
}
