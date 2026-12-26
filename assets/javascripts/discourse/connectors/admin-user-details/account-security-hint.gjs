import AccountSecurityStaffHint from "../../components/account-security-staff-hint";

<template>
  {{#if @model.account_security_evasion_hint}}
    <AccountSecurityStaffHint @hint={{@model.account_security_evasion_hint}} />
  {{/if}}
</template>
