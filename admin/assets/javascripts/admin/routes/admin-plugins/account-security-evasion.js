import DiscourseRoute from "discourse/routes/discourse";
import { i18n } from "discourse-i18n";

export default class AdminPluginsAccountSecurityEvasionRoute extends DiscourseRoute {
  titleToken() {
    return i18n("admin.account_security.evasion.title");
  }
}
