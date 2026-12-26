import AccountSecurityStaffHint from "../../components/account-security-staff-hint";

<template>
  {{#if @reviewable.signup_approval}}
    {{#if @reviewable.account_security_evasion_hint}}
      <AccountSecurityStaffHint @hint={{@reviewable.account_security_evasion_hint}} />
    {{/if}}
  {{/if}}
</template>
