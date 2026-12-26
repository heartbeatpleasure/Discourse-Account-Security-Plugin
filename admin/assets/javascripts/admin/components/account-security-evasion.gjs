import Component from "@glimmer/component";
import { action } from "@ember/object";
import { tracked } from "@glimmer/tracking";
import { fn } from "@ember/helper";
import { on } from "@ember/modifier";
import { eq } from "discourse/truth-helpers";
import { ajax } from "discourse/lib/ajax";
import { popupAjaxError } from "discourse/lib/ajax-error";
import getURL from "discourse/lib/get-url";
import { i18n } from "discourse-i18n";
import { formatAccountSecurityDateTime as date } from "../lib/account-security-date";

const api = "/admin/plugins/account-security/evasion.json";
const root = "admin.account_security.";
const key = root + "evasion.";
const corr = root + "correlations.";
const status = (value) => i18n(corr + "statuses." + value);
const overview = getURL("/admin/plugins/account-security");
const pairs = getURL("/admin/plugins/account-security-correlations");
const settings = getURL("/admin/site_settings/category/all_results?filter=account_security_evasion");

export default class AccountSecurityEvasion extends Component {
  @tracked data;
  @tracked busy = false;
  @tracked selected;
  @tracked decision = "";
  @tracked note = "";
  @tracked confirmed = false;
  @tracked saved = false;
  @tracked filter = "work";
  @tracked query = "";
  @tracked previous = [];
  current = {};
  filters = ["work", "new", "existing", "strong", "monitor", "all"].map((id) => ({
    id, text: i18n(key + "filter_" + id),
  }));
  options = ["open", "monitor", "dismissed"].map((id) => ({ id, text: status(id) }));

  constructor() {
    super(...arguments);
    this.load("first");
  }

  get blocked() {
    return this.busy || !this.confirmed || !this.note.trim() || this.note.length > 500;
  }

  decorate(row) {
    return {
      ...row,
      sourceStart: date(row.start),
      sourceEnd: date(row.finish),
      registered: date(row.created),
      latest: date(row.last_activity),
      before: date(row.browser_before),
      after: date(row.browser_after),
      sent: date(row.notified),
      scopeLabel: i18n(corr + "investigate." + row.scope),
      confidenceLabel: i18n(corr + "confidences." + row.confidence),
      state: status(row.decision),
      pairState: status(row.pair_status),
      link: pairs + "?pair_id=" + row.id,
      kind: i18n(key + (row.fresh ? "new" : "existing")),
    };
  }

  @action
  input(field, event) {
    this[field] = field === "confirmed" ? event.target.checked : event.target.value;
    if (field !== "confirmed") { this.confirmed = false; }
  }

  @action
  edit(row) {
    this.selected = row;
    this.decision = row?.decision || "open";
    this.note = "";
    this.confirmed = false;
    this.saved = false;
  }

  async fetchRows(params, history) {
    const response = await ajax(api, { data: params });
    if (this.isDestroying || this.isDestroyed) { return; }
    this.current = params;
    this.query = params.q;
    this.filter = params.filter;
    this.previous = history;
    this.data = { ...response, items: (response.items || []).map((r) => this.decorate(r)) };
  }

  @action
  async load(mode) {
    if (this.busy) { return; }
    this.busy = true;
    this.edit(null);
    const history = [...this.previous];
    let params = { filter: this.filter, q: this.query.trim() };
    if (mode === "next") {
      history.push(this.current);
      params = { ...this.current, before_id: this.data.next_id };
    } else if (mode === "prev") {
      params = history.pop();
    } else {
      history.length = 0;
    }
    try {
      await this.fetchRows(params, history);
    } catch (e) {
      this.data = null;
      popupAjaxError(e);
    } finally {
      this.busy = false;
    }
  }

  @action
  async save() {
    if (this.blocked || !this.selected) { return; }
    this.busy = true;
    try {
      await ajax(api, { type: "PUT", data: {
        pair_id: this.selected.id, revision: this.selected.revision,
        confirmed: true, decision: this.decision, note: this.note.trim(),
      } });
      this.selected = null;
      this.saved = true;
      this.data = null;
      await this.fetchRows(this.current, this.previous);
    } catch (e) {
      this.confirmed = false;
      popupAjaxError(e);
    } finally {
      this.busy = false;
    }
  }

  <template>
    <style>
      .as-evasion { container-type:inline-size; display:grid; gap:1rem; overflow-wrap:anywhere; }
      .as-evasion :is(h1,h3,p) { margin:0; }
      .as-evasion .ase-line { display:flex; flex-wrap:wrap; align-items:center; gap:.6rem; }
      .as-evasion .ase-line > :first-child { margin-inline-end:auto; }
      .as-evasion .ase-info { padding:.9rem; border-inline-start:3px solid var(--tertiary); background:var(--tertiary-very-low); }
      .as-evasion .ase-box { display:grid; gap:.9rem; padding:1rem; border:1px solid var(--primary-low); border-radius:9px; }
      .as-evasion :is(.ase-fields,.ase-grid,.ase-form) { display:grid; grid-template-columns:minmax(0,1fr); gap:.8rem; }
      .as-evasion .ase-fields { align-items:end; }
      .as-evasion label { margin:0; }
      .as-evasion .ase-fields label { display:grid; gap:.35rem; min-width:0; }
      .as-evasion :is(select,input[type=search],.btn) { box-sizing:border-box; height:2.55rem; min-height:2.55rem; margin:0; }
      .as-evasion :is(select,input[type=search],textarea) { width:100%; min-width:0; max-width:100%; margin:0; }
      .as-evasion .ase-grid > div { background:var(--primary-very-low); padding:.75rem; border-radius:6px; min-width:0; }
      .as-evasion small { display:block; color:var(--primary-high); }
      .as-evasion .ase-kind { color:var(--tertiary); font-weight:600; }
      .as-evasion .ase-form { border-top:1px solid var(--primary-low); padding-top:1rem; }
      @container (min-width: 44rem) {
        .as-evasion .ase-grid { grid-template-columns:repeat(3,minmax(0,1fr)); }
        .as-evasion .ase-fields { grid-template-columns:minmax(16rem,1fr) minmax(12rem,1fr) auto; }
      }
    </style>
    <div class="as-evasion">
      <div class="ase-line">
        <h1>{{i18n "admin.account_security.evasion.title"}}</h1>
        <a class="btn" href={{overview}}>{{i18n "admin.account_security.back_overview"}}</a>
        <a class="btn" href={{settings}}>{{i18n "admin.account_security.open_settings"}}</a>
      </div>
      <p class="ase-info">{{i18n "admin.account_security.evasion.warning"}}</p>
      {{#if this.saved}}<p role="status">{{i18n "admin.account_security.correlations.investigate.saved"}}</p>{{/if}}
      {{#if this.data.enabled}}
        <div class="ase-box">
          <div class="ase-line">
            <a href={{pairs}}>{{i18n "admin.account_security.correlations.investigate.registry"}}</a>
            {{#if this.data.alerts}}{{i18n "admin.account_security.evasion.alerts_on"}}{{else}}{{i18n "admin.account_security.evasion.alerts_off"}}{{/if}}
          </div>
          <details>
            <summary>{{i18n "admin.account_security.evasion.how"}}</summary>
            <p>{{i18n "admin.account_security.evasion.rules"}}</p>
          </details>
          {{#unless this.data.sessions}}<p>{{i18n "admin.account_security.evasion.no_sessions"}}</p>{{/unless}}
          <div class="ase-fields">
            <label>{{i18n "admin.account_security.evasion.show"}}
              <select disabled={{this.busy}} {{on "change" (fn this.input "filter")}}>
                {{#each this.filters as |f|}}<option value={{f.id}} selected={{eq this.filter f.id}}>{{f.text}}</option>{{/each}}
              </select>
            </label>
            <label>{{i18n "admin.account_security.evasion.search"}}
              <input type="search" maxlength="100" disabled={{this.busy}} value={{this.query}} {{on "input" (fn this.input "query")}} />
            </label>
            <button type="button" class="btn btn-primary" disabled={{this.busy}} {{on "click" (fn this.load "first")}}>{{i18n "admin.account_security.evasion.apply"}}</button>
          </div>
        </div>
        {{#each this.data.items as |row|}}
          <article class="ase-box">
            <div class="ase-line">
              <h3>{{row.source}} → {{row.target}}</h3>
              <span class="ase-kind">{{row.kind}}</span>
              <strong>{{row.state}}</strong>
            </div>
            <div class="ase-grid">
              <div><small>{{i18n "admin.account_security.evasion.period"}}</small>{{row.sourceStart}} → {{row.sourceEnd}}<small>{{row.scopeLabel}}</small></div>
              <div><small>{{i18n "admin.account_security.evasion.created"}}</small>{{row.registered}}<small>{{i18n "admin.account_security.evasion.activity"}}</small>{{row.latest}}</div>
              <div><small>{{i18n "admin.account_security.evasion.pair"}}</small>{{row.score}} · {{row.confidenceLabel}}<small>{{row.pairState}}</small></div>
            </div>
            {{#if row.browser_after}}
              <p>{{i18n "admin.account_security.evasion.browser"}} {{row.before}} → {{row.after}}</p>
            {{else}}
              <small>{{i18n "admin.account_security.evasion.unverified"}}</small>
            {{/if}}
            {{#if row.suppressed}}<small>{{i18n "admin.account_security.evasion.suppressed"}}</small>{{/if}}
            {{#if row.notified}}<small>{{i18n "admin.account_security.evasion.sent"}} {{row.sent}}</small>{{/if}}
            {{#if row.note}}<p>{{row.note}}</p>{{/if}}
            <div class="ase-line">
              <a href={{row.link}}>{{i18n "admin.account_security.evasion.details"}}</a>
              {{#unless row.suppressed}}
                <button type="button" class="btn" disabled={{this.busy}} {{on "click" (fn this.edit row)}}>{{i18n "admin.account_security.evasion.review"}}</button>
              {{/unless}}
            </div>
            {{#if (eq row.id this.selected.id)}}
              <div class="ase-form">
                <select disabled={{this.busy}} aria-label={{i18n "admin.account_security.status"}} {{on "change" (fn this.input "decision")}}>
                  {{#each this.options as |opt|}}<option value={{opt.id}} selected={{eq opt.id this.decision}}>{{opt.text}}</option>{{/each}}
                </select>
                <textarea rows="2" maxlength="500" disabled={{this.busy}} value={{this.note}} placeholder={{i18n "admin.account_security.correlations.investigate.reason"}} aria-label={{i18n "admin.account_security.correlations.investigate.reason"}} {{on "input" (fn this.input "note")}}></textarea>
                <label><input type="checkbox" disabled={{this.busy}} checked={{this.confirmed}} {{on "change" (fn this.input "confirmed")}} /> {{i18n "admin.account_security.evasion.confirm"}}</label>
                <div class="ase-line">
                  <button type="button" class="btn" disabled={{this.busy}} {{on "click" (fn this.edit null)}}>{{i18n "admin.account_security.correlations.investigate.cancel"}}</button>
                  <button type="button" class="btn btn-primary" disabled={{this.blocked}} {{on "click" this.save}}>{{i18n "admin.account_security.correlations.investigate.save"}}</button>
                </div>
              </div>
            {{/if}}
          </article>
        {{else}}
          <p>{{i18n "admin.account_security.evasion.empty"}}</p>
        {{/each}}
        {{#if this.data.skipped}}<small>{{i18n "admin.account_security.evasion.skipped" total=this.data.skipped}}</small>{{/if}}
        <div class="ase-line">
          {{#if this.previous.length}}<button type="button" class="btn" disabled={{this.busy}} {{on "click" (fn this.load "prev")}}>{{i18n "admin.account_security.evasion.prev"}}</button>{{/if}}
          {{#if this.data.next_id}}<button type="button" class="btn" disabled={{this.busy}} {{on "click" (fn this.load "next")}}>{{i18n "admin.account_security.correlations.investigate.next"}}</button>{{/if}}
        </div>
      {{else}}
        {{#if this.data}}<p>{{i18n "admin.account_security.evasion.disabled"}}</p>{{/if}}
        <button type="button" class="btn" disabled={{this.busy}} {{on "click" (fn this.load "first")}}>{{i18n "admin.account_security.correlations.refresh"}}</button>
      {{/if}}
      {{#if this.busy}}<p role="status">{{i18n "admin.account_security.evasion.loading"}}</p>{{/if}}
    </div>
  </template>
}
