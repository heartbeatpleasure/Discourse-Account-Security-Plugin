import Component from "@glimmer/component";
import { tracked } from "@glimmer/tracking";
import { action } from "@ember/object";
import { fn } from "@ember/helper";
import { on } from "@ember/modifier";
import { ajax } from "discourse/lib/ajax";
import { popupAjaxError } from "discourse/lib/ajax-error";
import { i18n } from "discourse-i18n";
import { eq } from "discourse/truth-helpers";
import { formatAccountSecurityDateTime as date } from "../lib/account-security-date";

const key = "admin.account_security.correlations.investigate.";
const decisions = ["clarify", "account_only", "primary_permitted", "all_restricted", "excluded", "automatic"];

export default class AccountSecurityInvestigations extends Component {
  @tracked data;
  @tracked busy = false;
  @tracked selected;
  @tracked query = "";
  @tracked decision = "";
  @tracked reason = "";
  @tracked confirmed = false;
  @tracked saved = false;
  cursor;
  term;

  get endpoint() {
    return "/admin/plugins/account-security/correlations/" +
      (this.args.registry ? "suspensions" : "evidence") + ".json";
  }

  get title() {
    return i18n(key + (this.args.registry ? "registry" : this.args.eventId ? "matches" : "restore"));
  }

  get options() {
    return decisions.filter((v) => v !== "primary_permitted" || this.selected?.primary)
      .map((value) => ({ value, label: i18n(key + value) }));
  }

  get blocked() {
    return this.busy || !this.confirmed ||
      (this.args.registry && (!this.decision || !this.reason.trim() || this.reason.length > 500));
  }

  async fetchRows(cursor, term) {
    const result = await ajax(this.endpoint, {
      data: { q: term, event_id: this.args.eventId, before_id: cursor },
    });
    this.cursor = cursor;
    this.term = term;
    this.data = {
      ...result,
      items: result.items.map((row) => ({
        ...row,
        when: date(row.observed || row.started) || "—",
        end: row.until && date(row.until),
        previous: row.reviewed && date(row.reviewed),
        outcome: row.effective && i18n(key + row.effective),
        suggested: row.suggestion && i18n(key + row.suggestion),
        prior: row.decision && i18n(key + row.decision),
        canChange: result.enabled || row.exclusion_id || this.args.registry,
        button: i18n(key + (this.args.registry ? "review" : row.exclusion_id ? "undo" : "exclude")),
      })),
    };
  }

  @action
  async load(next) {
    if (this.busy) { return; }
    this.busy = true;
    this.selected = null;
    this.saved = false;
    try {
      await this.fetchRows(next ? this.data.next_id : undefined, next ? this.term : this.query);
    } catch (error) {
      this.data = null;
      popupAjaxError(error);
    } finally {
      this.busy = false;
    }
  }

  @action
  edit(row) {
    this.selected = row;
    this.confirmed = false;
    this.saved = false;
    this.reason = "";
    this.decision = "";
  }

  @action
  input(field, event) {
    this[field] = field === "confirmed" ? event.target.checked : event.target.value;
    if (field !== "confirmed") { this.confirmed = false; }
  }

  @action
  async save() {
    if (!this.selected || this.blocked) { return; }
    this.busy = true;
    const r = this.selected;
    const data = this.args.registry
      ? { user_id: r.id, fingerprint: r.fingerprint, revision: r.revision,
          decision: this.decision, reason: this.reason.trim() }
      : { observation_id: r.id, event_id: r.event_id, exclusion_id: r.exclusion_id,
          operation: r.exclusion_id ? "restore" : "exclude" };
    try {
      await ajax(this.endpoint, { type: "PUT", data: { ...data, confirmed: true } });
      this.selected = null;
      this.saved = true;
      this.data = null;
      await this.fetchRows(this.cursor, this.term);
    } catch (error) {
      this.confirmed = false;
      popupAjaxError(error);
    } finally {
      this.busy = false;
    }
  }

  <template>
    <details class="as-investigate">
      <summary>{{this.title}}</summary>
      {{#if @registry}}
        <p>{{i18n "admin.account_security.correlations.investigate.about"}}</p>
      {{else}}
        <p>{{i18n "admin.account_security.correlations.investigate.warning"}}</p>
      {{/if}}
      <div class="as-investigate-actions">
        {{#if @registry}}
          <input type="search" maxlength="100" value={{this.query}} aria-label={{i18n "admin.account_security.correlations.investigate.search"}} placeholder={{i18n "admin.account_security.correlations.investigate.search"}} {{on "input" (fn this.input "query")}} />
        {{/if}}
        <button type="button" class="btn" disabled={{this.busy}} {{on "click" (fn this.load false)}}>{{i18n "admin.account_security.correlations.investigate.load"}}</button>
      </div>
      {{#if this.saved}}
        <p role="status">{{i18n "admin.account_security.correlations.investigate.saved"}}
          {{#unless @registry}}{{i18n "admin.account_security.correlations.investigate.scan"}}{{/unless}}
        </p>
      {{/if}}
      {{#if this.data}}
        {{#unless @registry}}
          {{#unless this.data.enabled}}<p>{{i18n "admin.account_security.correlations.investigate.disabled"}}</p>{{/unless}}
        {{/unless}}
        {{#each this.data.items as |row|}}
          <div class="as-investigate-item">
            <div>
              <strong>{{row.username}}</strong>
              <small>{{row.when}} {{#if row.end}}→ {{row.end}}{{/if}}</small>
              {{#if @registry}}
                <small>{{i18n "admin.account_security.correlations.investigate.links"}} {{row.count}} · {{row.suggested}} {{row.primary}}</small>
                {{#if row.previous}}<small>{{row.previous}} · {{row.prior}} · {{row.reason}}</small>{{/if}}
              {{else}}
                <small>#{{row.event_id}} · #{{row.id}}</small>
              {{/if}}
            </div>
            <div>
              <strong>{{row.outcome}}</strong>
              {{#if row.stale}}<small>{{i18n "admin.account_security.correlations.investigate.changed"}}</small>{{/if}}
              {{#if row.exclusion_id}}{{i18n "admin.account_security.correlations.investigate.excluded_sample"}}{{/if}}
            </div>
            {{#if row.canChange}}
              <button type="button" class="btn" disabled={{this.busy}} {{on "click" (fn this.edit row)}}>{{row.button}}</button>
            {{/if}}
            {{#if (eq this.selected.id row.id)}}
              <div class="as-investigate-edit">
                {{#if @registry}}
                  <select aria-label={{row.button}} disabled={{this.busy}} {{on "change" (fn this.input "decision")}}>
                    <option value="" selected={{eq this.decision ""}}>{{i18n "admin.account_security.correlations.investigate.choose"}}</option>
                    {{#each this.options as |option|}}
                      <option value={{option.value}} selected={{eq option.value this.decision}}>{{option.label}}</option>
                    {{/each}}
                  </select>
                  <textarea rows="2" maxlength="500" aria-label={{i18n "admin.account_security.correlations.investigate.reason"}} placeholder={{i18n "admin.account_security.correlations.investigate.reason"}} value={{this.reason}} disabled={{this.busy}} {{on "input" (fn this.input "reason")}}></textarea>
                {{/if}}
                <label><input type="checkbox" checked={{this.confirmed}} disabled={{this.busy}} {{on "change" (fn this.input "confirmed")}} /> {{i18n "admin.account_security.correlations.investigate.confirm"}} · {{row.button}} · {{row.username}}</label>
                <div class="as-investigate-actions">
                  <button type="button" class="btn btn-primary" disabled={{this.blocked}} {{on "click" this.save}}>{{i18n "admin.account_security.correlations.investigate.save"}}</button>
                  <button type="button" class="btn" disabled={{this.busy}} {{on "click" (fn this.edit null)}}>{{i18n "admin.account_security.correlations.investigate.cancel"}}</button>
                </div>
              </div>
            {{/if}}
          </div>
        {{else}}
          <p>{{i18n "admin.account_security.correlations.investigate.empty"}}</p>
        {{/each}}
        {{#if this.data.next_id}}
          <button type="button" class="btn" disabled={{this.busy}} {{on "click" (fn this.load true)}}>{{i18n "admin.account_security.correlations.investigate.next"}}</button>
        {{/if}}
      {{/if}}
    </details>
  </template>
}
