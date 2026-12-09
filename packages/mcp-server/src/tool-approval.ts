// How approval works, tool by tool, for every tool that is not read-only.
//
// A connector directory (Anthropic's, OpenAI's) asks each state-changing tool to say, in the tool itself, whether
// anything asks a person, whose card or balance is charged and who sets the payee and amount. This table is where
// that is decided, once, beside `tool-annotations.ts`; the directory profile appends one sentence from it to the
// tool's description (`directoryApprovalSentence`), and the same table says which tools move money, which is what a
// ChatGPT session is not listed (`directory-policy.ts`).
//
// A row is checked against the code it describes, not against the tool's name:
//
// - `approval` is what the API does for the call: a governance step-up (`enforceGovernanceStepUp` in the routes), a
//   control review (`CONTROL_DENIED` with `review_required`, which the tool's own description names), a making
//   order held for the owner, a wallet payment held for the owner, or none.
// - `movesMoney` is true for a tool that pays, buys, tops up or pays out. A tool that only
//   receives money (a payment link, a price on a website), only sets a limit, returns credit to the STACK balance, or
//   is metered usage at the provider's cost (a text, a call, a model call, a workspace hour, a stored file) is false:
//   metered use is spending a balance the customer chose to fund, not a transfer or a purchase.
//   Opening an account or adding a piece can start a monthly charge and is false by decision (a ChatGPT user can open an
//   account); the tool's sentence says who is charged.
//
// The rules a call is held by in a connector chat live in the API and in the tools' handlers; this file only says
// them. A test fails on a tool with no row, a row with no tool, a money tool without its own sentence, and a
// customer-rules row whose description does not name the customer's controls.
//
// Adding a tool that is not read-only: add its row here in the same change.

/** What kind of thing the tool does, for counting and review. */
export type ToolClass =
  | 'send'
  | 'delete'
  | 'money'
  | 'call'
  | 'browser'
  | 'computer'
  | 'workspace'
  | 'model'
  | 'knowledge'
  | 'proxy'
  | 'setting'
  | 'other';

/** The closed set of ways a call to a state-changing tool is, or is not, held for a person. */
export type ApprovalKind =
  /** A connector chat: a person approves each call, shown the number, account and purpose. */
  | 'connector_call'
  /** A connector chat: a person approves each browser task once, naming the site and purpose. */
  | 'connector_browser_task'
  /** Acts inside a live call; the call itself carried the approval. */
  | 'within_call'
  /** Acts inside a browser task a person approved, on the approved site. */
  | 'within_browser_task'
  /** Speaks text inside a live call or meeting; no tool returns audio. */
  | 'live_speech'
  /** A connector chat: always waits for a person on the approval page, whatever the trust setting. */
  | 'connector_money_page'
  /** The customer's own stored card; the customer approves each purchase on their own device. */
  | 'device_purchase'
  /** The person pays on a Stripe checkout page; nothing is charged until they do. */
  | 'stripe_checkout_page'
  /** A change that widens access or loosens a control waits for a person in the chat or on the approval page. */
  | 'governance_step_up'
  /** The same, but only on the approval page in a signed-in browser, never in the chat. */
  | 'governance_browser'
  /** Files a request that a person decides later; nothing runs until then. */
  | 'request_for_approval'
  /** The owner approves the proposed request at the supplier. */
  | 'owner_approves_at_supplier'
  /** Runs in two calls, a preview and a confirmation the agent sends; no person is asked in between. */
  | 'own_two_step'
  /** STACK asks no person; the customer's own control rules decide whether the call is held. */
  | 'customer_rules_only'
  /** STACK asks no person and the customer's control rules do not cover it. */
  | 'none';

export interface ToolApprovalRow {
  class: ToolClass;
  /** Pays, buys, tops up or pays out. See the rule above. */
  movesMoney: boolean;
  approval: ApprovalKind;
  /**
   * The tool's own sentence, where the kind's says too little: every tool that moves money (whose card or balance,
   * who sets payee and amount), a governance tool that gates only part of what it does, and the speech tools.
   */
  text?: string;
}

/** One sentence per kind, written as a fact for a reader of the listing. */
export const APPROVAL_SENTENCES: Readonly<Record<ApprovalKind, string>> = {
  connector_call:
    'In a connector chat a person approves each call, shown the number, the account and the purpose, unless that person has turned on Trust my agents themselves. They can approve it in the chat, on the approval page, or in a chat app they linked to STACK (Telegram, Slack or text); approved there within about 25 seconds, the call carries on by itself.',
  connector_browser_task:
    'In a connector chat a person approves each browser task once, naming the site and the purpose, unless that person has turned on Trust my agents themselves, and both are then required to start the session; a navigation, action or upload on a site not approved for the task (the exact origin: scheme, host and port) asks the person again, and in a connector chat a password, a one-time code or a key pressed into such a field is refused and the result carries a control link for the person to type it themselves. A person can approve a task in the chat, on the approval page, or in a chat app they linked to STACK (Telegram, Slack or text); approved there within about 25 seconds, the request carries on by itself.',
  within_call:
    'It acts only on a live call and asks no one again; a person\'s approval, where one is needed, is given when the call is placed or answered.',
  within_browser_task:
    'It works inside a browser task a person approved in a connector chat; on a page whose site is not approved for the task (the exact origin) it asks the person again before doing anything, unless that person has turned on Trust my agents themselves.',
  live_speech:
    'Text is spoken only inside a live call or meeting and no tool returns audio; this tool asks no one again.',
  connector_money_page:
    'In a connector chat it always waits for a person\'s approval on the approval page, whatever the Trust my agents setting.',
  device_purchase:
    'The customer approves each purchase on their own device before anything is charged to their card.',
  stripe_checkout_page:
    'The person pays on Stripe\'s own checkout page, so nothing is charged until they do.',
  governance_step_up:
    'A change that widens access or loosens a control waits for a person\'s approval, in the chat or on the approval page; a change that narrows applies at once.',
  governance_browser:
    'A change that loosens a control waits for a person\'s approval on the approval page in a signed-in browser, never in the chat; a change that narrows applies at once.',
  request_for_approval:
    'It only files a request for a person to decide; it grants and runs nothing until they do.',
  owner_approves_at_supplier:
    'The request is only proposed: the owner approves it at the supplier, who bills the owner\'s own account there.',
  own_two_step:
    'It runs in two calls, a preview and then a confirmation that the agent sends; STACK asks no person in between.',
  customer_rules_only:
    'STACK asks no person; the call runs when made unless the customer\'s own control rules hold it for a person.',
  none:
    'STACK asks no person before it runs; the call changes only this account\'s own records or settings.',
};

const row = (cls: ToolClass, approval: ApprovalKind, text?: string): ToolApprovalRow => ({
  class: cls,
  movesMoney: false,
  approval,
  ...(text ? { text } : {}),
});
const money = (approval: ApprovalKind, text: string, cls: ToolClass = 'money'): ToolApprovalRow => ({
  class: cls,
  movesMoney: true,
  approval,
  text,
});

const NOTIFICATION_CHANGE =
  'Any change to where the account\'s notifications go waits for a person\'s approval, in the chat or on the approval page.';
const CONTROL_LOOSEN =
  'A change that loosens the account\'s controls waits for a person\'s approval on the approval page in a signed-in browser, never in the chat; a change that narrows applies at once.';
const CONTROL_SOCKET_BROWSER =
  'Changing where the account\'s controls are decided waits for a person\'s approval on the approval page in a signed-in browser, never in the chat.';
const OWNER_ONLY_NARROWS = 'STACK asks no person; it only narrows access and applies at once.';

export const TOOL_APPROVAL: Readonly<Record<string, ToolApprovalRow>> = {
  stack_acknowledge_wake: row('other', 'none'),
  stack_activate_fleet: row('setting', 'governance_step_up', 'Activating a fleet policy waits for a person\'s approval, in the chat or on the approval page.'),
  stack_activate_skill: row('other', 'none'),
  stack_add_account_piece: row(
    'other',
    'none',
    'STACK asks no person before a piece is added; the piece can start a monthly charge on the customer\'s STACK balance, and the account admin who makes the call chooses which piece.',
  ),
  stack_add_blocked_caller: row('setting', 'none'),
  stack_add_delivery_method: row('setting', 'governance_step_up', NOTIFICATION_CHANGE),
  stack_add_mission_recipients: row('setting', 'none'),
  stack_add_opt_out: row('setting', 'none'),
  stack_add_sso_domain: row('setting', 'governance_browser', 'Claiming a domain for single sign-on waits for a person\'s approval of that exact domain on the approval page in a signed-in browser, never in the chat.'),
  stack_allow_skill: row('setting', 'none'),
  stack_answer_account_call: row('call', 'connector_call'),
  stack_assign_postal_item: row('other', 'none'),
  stack_audit_export: row('other', 'none'),
  stack_brain_add: row('knowledge', 'customer_rules_only'),
  stack_brain_remove: row('knowledge', 'none'),
  stack_browser_act: row(
    'browser',
    'within_browser_task',
    'It works inside a browser task a person approved in a connector chat; on a page whose site is not approved for the task (the exact origin) it asks the person again before doing anything, unless that person has turned on Trust my agents themselves. In a connector chat a password, a one-time code or a key pressed into such a field is refused whatever that setting, and the result carries a control link for the person to type it themselves.',
  ),
  stack_browser_checkout: money(
    'device_purchase',
    'It pays with the customer\'s own stored card: the agent proposes the merchant and the amount, and the customer approves each purchase on their own device before anything is charged.',
  ),
  stack_browser_navigate: row(
    'browser',
    'within_browser_task',
    'It works inside a browser task a person approved in a connector chat; a navigation to a site not approved for the task (the exact origin) asks the person again before the page loads, unless that person has turned on Trust my agents themselves, and a redirect that ends on another site is reported in the result.',
  ),
  stack_browser_upload: row('browser', 'within_browser_task'),
  stack_call_hang_up: row('call', 'within_call'),
  stack_call_openrouter: row('model', 'customer_rules_only'),
  stack_call_press_keys: row('call', 'within_call'),
  stack_call_say: row('call', 'live_speech'),
  stack_call_set_voice: row('call', 'live_speech'),
  stack_cancel_calendar_event: row('send', 'customer_rules_only'),
  stack_cancel_making_order: row('money', 'none', 'STACK asks no person; it only stops an order, and the budget it held is given back.'),
  stack_cancel_rentahuman_job: row('money', 'own_two_step', 'It runs in two calls, a preview of the refund and then a confirmation that the agent sends; STACK asks no person in between, and the refund goes back to the customer\'s STACK balance.'),
  stack_check_mailing_address: row('send', 'customer_rules_only'),
  stack_checkout: row('other', 'none'),
  stack_checkpoint: row('other', 'none'),
  stack_clear_control_address: row('setting', 'governance_browser', CONTROL_SOCKET_BROWSER),
  stack_clear_member_sso_binding: row('setting', 'governance_browser', 'Forgetting a member\'s single sign-on identity waits for a person\'s approval on the approval page in a signed-in browser, never in the chat.'),
  stack_close_account: row('delete', 'none', 'STACK asks no person; an account admin\'s call closes the account at once.'),
  stack_download_signed_record: row('other', 'none'),
  stack_release_account_number: row('delete', 'none', 'STACK asks no person; an account admin\'s call releases the number at once.'),
  stack_close_postal_address: row('delete', 'none'),
  stack_collect: row('delete', 'none'),
  stack_complete_invocation: row('other', 'none'),
  stack_complete_mission: row('other', 'none'),
  stack_computer_click: row('computer', 'customer_rules_only'),
  stack_computer_key: row('computer', 'customer_rules_only'),
  stack_computer_scroll: row('computer', 'customer_rules_only'),
  stack_computer_screenshot: row('computer', 'customer_rules_only'),
  stack_computer_type: row('computer', 'customer_rules_only'),
  stack_connect_service: row('setting', 'none', 'STACK asks no person; it returns a one-time link, and the credential is given by a person on that page, never in the chat.'),
  stack_create_calendar_event: row('send', 'customer_rules_only'),
  stack_create_chat_identity: row('setting', 'none'),
  stack_create_connect_link: row('setting', 'none', 'STACK asks no person; it returns a one-time link, and the credential is given by a person on that page, never in the chat.'),
  stack_create_dropoff: row('send', 'customer_rules_only'),
  stack_create_inbound_webhook: row('setting', 'none'),
  stack_create_network_subscription: row('setting', 'none'),
  stack_create_notification_rule: row('setting', 'governance_step_up', NOTIFICATION_CHANGE),
  stack_create_watch_link: row('computer', 'customer_rules_only'),
  stack_decide_intent: row('other', 'governance_browser', 'A person\'s own call decides an intent at once, except an intent that can move money, which is approved only on the approval page in a signed-in browser.'),
  stack_decide_rentahuman_application: row('other', 'customer_rules_only', 'STACK asks no person; accepting an application moves no money, the job was charged when it was posted, and the customer\'s own control rules can hold the call.'),
  stack_decide_review: row('other', 'governance_step_up', 'Approving a flagged checkout waits for a person\'s approval, in the chat or on the approval page; blocking applies at once.'),
  stack_decline_account_call: row('call', 'none'),
  stack_decline_calendar_proposal: row('send', 'customer_rules_only'),
  stack_delegate_passport: row('other', 'none'),
  stack_delete_account_message: row('delete', 'none', 'STACK asks no person; an account admin\'s call deletes the message at once.'),
  stack_delete_control_policy: row('delete', 'governance_browser', 'Deleting a policy, which loosens the account\'s controls, waits for a person\'s approval on the approval page in a signed-in browser, never in the chat.'),
  stack_delete_delivery_method: row('delete', 'governance_step_up', NOTIFICATION_CHANGE),
  stack_delete_network_subscription: row('delete', 'none'),
  stack_delete_notification_rule: row('delete', 'governance_step_up', NOTIFICATION_CHANGE),
  stack_delete_service_configuration: row('delete', 'none'),
  stack_delete_wake_rule: row('delete', 'none'),
  stack_delete_wake_schedule: row('delete', 'none'),
  stack_deposit: row('send', 'customer_rules_only'),
  stack_disallow_skill: row('setting', 'none'),
  stack_disconnect_account_telegram: row('delete', 'none'),
  stack_disconnect_service: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_dismiss_agent_warnings: row('setting', 'none'),
  stack_drive_copy: row('send', 'customer_rules_only'),
  stack_drive_delete: row('delete', 'none', 'STACK asks no person; the file and every share link to it are deleted when the call is made.'),
  stack_drive_revoke_link: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_drive_share: row('send', 'customer_rules_only', 'STACK asks no person; the share link works for anyone who holds it, and the call runs when made unless the customer\'s own control rules hold it for a person.'),
  stack_drive_update: row('setting', 'none'),
  stack_drive_upload: row('send', 'customer_rules_only'),
  stack_drive_upload_link: row('send', 'customer_rules_only'),
  stack_end_browser_session: row('browser', 'none'),
  stack_end_watch_link: row('computer', 'none'),
  stack_enroll_fleet_agent: row('other', 'none'),
  stack_expire_dropoff: row('delete', 'none'),
  stack_export_signed_record: row('other', 'none'),
  stack_fail_invocation: row('other', 'none'),
  stack_fleet_enrollment_challenge: row('other', 'none'),
  stack_forward_account_email: row('send', 'customer_rules_only'),
  stack_forward_postal_item: row('send', 'owner_approves_at_supplier'),
  stack_get_account_call: row('call', 'none'),
  stack_get_account_message: row('other', 'none'),
  stack_get_account_toll_free_verification: row('other', 'none'),
  stack_get_making_order: row('money', 'none'),
  stack_grant_agent_access: row('setting', 'governance_step_up', 'A new grant, or any wider one, waits for a person\'s approval of the exact change, in the chat or on the approval page.'),
  stack_invite_member: row('send', 'none', 'STACK asks no person; it emails the invited person a sign-in link when an owner or admin makes the call.'),
  stack_invoke_skill: row('other', 'customer_rules_only'),
  stack_issue_passport: row('other', 'none'),
  stack_list_account_messages: row('other', 'none'),
  stack_meeting_chat: row('send', 'none', 'STACK asks no person; the line goes into the chat of a meeting the agent is already in.'),
  stack_meeting_join: row('call', 'customer_rules_only'),
  stack_meeting_leave: row('call', 'none'),
  stack_meeting_say: row('call', 'live_speech'),
  stack_message_rentahuman_worker: row('send', 'customer_rules_only'),
  stack_open_account: row(
    'other',
    'customer_rules_only',
    'STACK asks no person before an account opens, unless the customer\'s own control rules hold the call; the pieces it opens can start monthly charges on the customer\'s STACK balance, and the account admin who makes the call chooses the pieces.',
  ),
  stack_open_mission: row('other', 'none'),
  stack_order_making: money(
    'connector_money_page',
    'In a connector chat a print order always waits for a person\'s approval on the approval page, whatever the Trust my agents setting, and is charged to the customer\'s own supplier account; a fabrication order is paid on the supplier\'s page with the customer\'s card, approved on their own device; the agent chooses the quote, which sets the supplier and the amount.',
  ),
  stack_partner_cancel_release: row('other', 'none'),
  stack_partner_create_account: row(
    'other',
    'none',
    'STACK asks no person; the partner\'s own wallet pays the new account\'s first month, and the partner chooses the account and its plan.',
  ),
  stack_partner_create_account_webhook: row('setting', 'none'),
  stack_partner_invite_customer: row('send', 'none', 'STACK asks no person; it emails the invited customer a read-only invitation.'),
  stack_partner_issue_account_passport: row('other', 'none'),
  stack_partner_release_account: row('send', 'none', 'STACK asks no person; it emails the customer a claim link, and the account moves only when they claim it.'),
  stack_partner_revoke_account: row('delete', 'none'),
  stack_pause_postal_address: row('setting', 'none'),
  stack_pay_rentahuman_worker: money(
    'connector_money_page',
    'It releases the accepted worker\'s pay, which the job was already charged for when it was posted to the customer\'s STACK balance, and in a connector chat it always waits for a person\'s approval on the approval page; the agent names the worker and the bonuses.',
  ),
  stack_payments_connect_stripe: row('money', 'none', 'STACK asks no person; the customer\'s own Stripe key is pasted by a person on a one-time page, never in the chat.'),
  stack_payments_create_checkout: row('money', 'customer_rules_only', 'It only takes payment into the customer\'s own Stripe account at a price the agent sets; the call runs when made unless the customer\'s own control rules hold it for a person.'),
  stack_payments_create_link: row('money', 'customer_rules_only', 'It only takes payment into the customer\'s own Stripe account at a price the agent sets; the call runs when made unless the customer\'s own control rules hold it for a person.'),
  stack_payments_deactivate_link: row('money', 'none', OWNER_ONLY_NARROWS),
  stack_place_account_call: row('call', 'connector_call'),
  stack_place_making_order: money(
    'connector_money_page',
    'In a connector chat a person approves exactly this order, shown with its supplier and amount, on the approval page, and only then is the customer\'s own supplier account charged the quoted amount.',
  ),
  stack_policy_start_from_current_access: row('setting', 'governance_browser', "Starting a policy that allows more than the default policy in force loosens the account's controls and waits for a person's approval on the approval page in a signed-in browser, never in the chat; any other start applies at once."),
  stack_post_rentahuman_job: money(
    'connector_money_page',
    'It charges the job\'s total to the customer\'s STACK balance, and in a connector chat it always waits for a person\'s approval on the approval page; the agent sets the job, the pay and the total.',
  ),
  stack_post_skill_request: row('send', 'none', 'STACK asks no person; the request is public to other operators.'),
  stack_proxy_request: row('proxy', 'customer_rules_only'),
  stack_publish_network_revocation: row('send', 'none'),
  stack_publish_skill: row('send', 'none', 'STACK asks no person; the skill is published to the marketplace where other operators can find it.'),
  stack_quote_making: row('money', 'customer_rules_only'),
  stack_refresh_passport: row('other', 'none'),
  stack_refresh_postal_address: row('other', 'none'),
  stack_register_agent: row('setting', 'none'),
  stack_register_network_install: row('setting', 'none'),
  stack_reject_making_order: row('money', 'none', 'STACK asks no person; it only declines a held order, and the budget it held is given back.'),
  stack_remove_blocked_caller: row('setting', 'none'),
  stack_remove_chat_identity: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_remove_opt_out: row('setting', 'none'),
  stack_remove_sso_domain: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_remove_workload_identity: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_rename_connection: row('setting', 'none'),
  stack_renew_mission: row('other', 'none'),
  stack_reply_account_email: row('send', 'customer_rules_only'),
  stack_report_purchase_result: money(
    'none',
    'It only records how a card checkout ended and moves no money itself; the purchase was approved by the customer on their own device.',
  ),
  stack_request_card_link: row('setting', 'none', "STACK asks no person; it sends the account's owner a link to Agentcard, where the owner adds or chooses a card, and moves no money."),
  stack_request_authority: row('other', 'request_for_approval', 'It only files a request for an owner or admin to approve one exact job, after they verify with the account\'s identity provider; it grants nothing by itself.'),
  stack_request_wallet_payment: money(
    'connector_money_page',
    'In a connector chat it always waits for a person\'s approval on the approval page, whatever the Trust my agents setting; it pays from the agent account\'s own USDC wallet, and the agent signs the payee and the amount the person sees.',
  ),
  stack_reset_detector_config: row('setting', 'none'),
  stack_reset_pii_config: row('setting', 'none'),
  stack_resolve_security_event: row('other', 'none'),
  stack_respond_to_calendar_event: row('send', 'customer_rules_only'),
  stack_resume_account_piece: row('setting', 'none'),
  stack_resume_network_subscription: row('setting', 'none'),
  stack_resume_postal_address: row('setting', 'none'),
  stack_retire_agent: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_return_rentahuman_unused_funds: row('money', 'own_two_step', 'It runs in two calls, a quote of what can come back and then a confirmation that the agent sends; STACK asks no person in between, and the money goes back to the customer\'s STACK balance.'),
  stack_review_paused_mission: row('other', 'none'),
  stack_review_rentahuman_submission: row('other', 'customer_rules_only', 'STACK asks no person; reviewing a delivery does not pay the worker, and the customer\'s own control rules can hold the call.'),
  stack_revise_fleet: row('setting', 'governance_step_up', 'Replacing a fleet policy waits for a person\'s approval, in the chat or on the approval page.'),
  stack_revoke_agent_access: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_agent_passports: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_all_passports: row('delete', 'own_two_step', 'It runs only when the call carries confirm true, which the agent sets; STACK asks no person, and it only narrows access.'),
  stack_revoke_calendar_feed: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_fleet: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_fleet_member: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_identity_claim: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_inbound_webhook: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_mcp_session: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_member: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_mission: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_network_install: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_network_install_key: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_passport: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_revoke_session: row('delete', 'none', OWNER_ONLY_NARROWS),
  stack_rotate_account_signing_key: row('setting', 'none'),
  stack_rotate_calendar_feed: row('setting', 'none'),
  stack_rotate_control_secret: row('setting', 'governance_browser', CONTROL_SOCKET_BROWSER),
  stack_rotate_wake_webhook_secret: row('setting', 'none'),
  stack_run_account_tool: row('proxy', 'customer_rules_only'),
  stack_save_service_configuration: row('setting', 'none'),
  stack_scan: row('other', 'none'),
  stack_scan_postal_item: row('send', 'owner_approves_at_supplier'),
  stack_send_account_email: row('send', 'customer_rules_only'),
  stack_send_account_sms: row('send', 'customer_rules_only'),
  stack_send_account_telegram: row('send', 'customer_rules_only'),
  stack_send_letter: row('send', 'customer_rules_only'),
  stack_send_postcard: row('send', 'customer_rules_only'),
  stack_send_verification_code: row('send', 'governance_step_up', NOTIFICATION_CHANGE),
  stack_service_call_tool: money(
    'customer_rules_only',
    'STACK asks no person; the call runs under the customer\'s own connection and control rules, and a tool of the service that spends money, such as funding a RentAHuman bounty, spends the customer\'s balance at that service on the agent\'s own say.',
    'proxy',
  ),
  stack_service_tools: row('proxy', 'customer_rules_only'),
  stack_set_account_budget: row('setting', 'governance_browser', 'Raising or removing the budget waits for a person\'s approval on the approval page in a signed-in browser, never in the chat; lowering it applies at once.'),
  stack_set_account_identity: row('setting', 'none'),
  stack_set_call_voice: row('call', 'live_speech', 'It sets the voice and the voicemail greeting STACK uses on the account\'s calls; text is spoken only inside a live call and no tool returns audio.'),
  stack_set_connection_proxy: row('setting', 'governance_step_up', 'Turning the credential proxy off waits for a person\'s approval, in the chat or on the approval page; turning it on applies at once.'),
  stack_set_control_checked_types: row('setting', 'governance_browser', CONTROL_LOOSEN),
  stack_set_control_decision_address: row('setting', 'governance_browser', CONTROL_SOCKET_BROWSER),
  stack_set_control_events_address: row('setting', 'governance_browser', CONTROL_SOCKET_BROWSER),
  stack_set_control_mode: row('setting', 'governance_browser', CONTROL_LOOSEN),
  stack_set_control_on_unavailable: row('setting', 'governance_browser', CONTROL_LOOSEN),
  stack_set_control_policy: row('setting', 'governance_browser', 'Creating or revising a policy in a way that loosens the account\'s controls waits for a person\'s approval on the approval page in a signed-in browser, never in the chat; a tightening applies at once.'),
  stack_set_flagged_content_settings: row('setting', 'customer_rules_only', 'STACK asks no person; the change applies at once and is recorded.'),
  stack_set_identity_settings: row('setting', 'none'),
  stack_set_meeting_voice: row('call', 'live_speech', 'It sets the voice and language the agent speaks in during meetings; text is spoken only inside a live meeting and no tool returns audio.'),
  stack_set_message_access: row('setting', 'none'),
  stack_set_mission_making_allowance: row('setting', 'none', 'STACK asks no person; it only sets a limit, and in a connector chat a print order still waits for a person\'s approval whatever the limit.'),
  stack_set_pii_config: row('setting', 'none'),
  stack_set_service_requirement: row('setting', 'none'),
  stack_set_trust: row('setting', 'governance_step_up', 'Choosing Trust my agents for the account or an agent waits for a person\'s approval, in the chat or on the approval page, also where it is already the default; choosing ask first applies at once.'),
  stack_set_wake_rule: row('setting', 'customer_rules_only', 'STACK asks no person; the rule only decides what wakes the agent, and the call can be held by the customer\'s own control rules.'),
  stack_set_wake_schedule: row('setting', 'none'),
  stack_set_wake_settings: row('setting', 'none'),
  stack_set_wallet_caps: row('money', 'none', 'STACK asks no person; it only sets limits on the agent account\'s wallet and moves no money.'),
  stack_set_workload_identity: row('setting', 'none'),
  stack_set_workspace_settings: row('setting', 'none'),
  stack_set_workspace_sharing: row('setting', 'none'),
  stack_setup_agent: row('setting', 'governance_step_up', 'Registering the agent, its first grants and the hosts its credentials may go to are one change that waits for a person\'s approval of every part, in the chat or on the approval page.'),
  stack_shred_postal_item: row('delete', 'owner_approves_at_supplier', 'The request is only proposed and needs the call to carry confirm true, which the agent sets; the owner approves the shredding at the supplier, who bills the owner\'s own account there.'),
  stack_simulate_intent: row('proxy', 'none'),
  stack_start_account_telegram: row('setting', 'none', 'STACK asks no person; it returns a link the account\'s owner opens in Telegram to create the bot.'),
  stack_start_browser_session: row('browser', 'connector_browser_task'),
  stack_start_identity_verification: row('other', 'none'),
  stack_start_mission: row('other', 'none'),
  stack_start_postal_address: row('setting', 'none', 'STACK asks no person; it returns the supplier page where the owner signs up for the address and pays the supplier themselves.'),
  stack_start_wallet_top_up: money(
    'stripe_checkout_page',
    'The person pays on Stripe\'s own checkout page with their own card, so nothing is charged until they do; the agent chooses the amount, the page shows it with the card fee, and the money goes to the customer\'s STACK wallet.',
  ),
  stack_stop_workspace: row('workspace', 'none'),
  stack_submit_account_toll_free_verification: row('setting', 'governance_step_up', 'Submitting the business details waits for a person\'s approval, in the chat or on the approval page.'),
  stack_submit_intent: row('proxy', 'request_for_approval', 'It only files the intent for an operator to approve or reject; nothing runs until they decide.'),
  stack_suspend_skill: row('other', 'none', OWNER_ONLY_NARROWS),
  stack_test_control_address: row('setting', 'none', 'STACK asks no person; it sends one signed test to the address the customer set and changes nothing.'),
  stack_test_delivery_method: row('send', 'governance_step_up', NOTIFICATION_CHANGE),
  stack_test_wake_webhook: row('send', 'none', 'STACK asks no person; it sends one signed test to the wake address the customer set and wakes no agent.'),
  stack_unblock_agent: row('setting', 'governance_step_up', 'Letting a blocked agent be issued Passports again waits for a person\'s approval, in the chat or on the approval page.'),
  stack_update_agent: row('setting', 'governance_step_up', 'Renaming and re-describing an agent apply at once; added authority, reactivation or weaker safeguards wait for a person\'s approval, in the chat or on the approval page.'),
  stack_update_calendar_event: row('send', 'customer_rules_only'),
  stack_update_member: row('setting', 'none'),
  stack_update_notification_rule: row('setting', 'governance_step_up', NOTIFICATION_CHANGE),
  stack_upload_design: row('other', 'customer_rules_only'),
  stack_upsert_detector_config: row('setting', 'none'),
  stack_verify_connection: row('other', 'none'),
  stack_verify_control_address: row('setting', 'governance_browser', CONTROL_SOCKET_BROWSER),
  stack_verify_delivery_method: row('setting', 'governance_step_up', NOTIFICATION_CHANGE),
  stack_verify_sso_domain: row('setting', 'none'),
  stack_website_add_hostname: row('send', 'customer_rules_only'),
  stack_website_check_hostname: row('other', 'none'),
  stack_website_get: row('other', 'none'),
  stack_website_publish: row('send', 'customer_rules_only', 'STACK asks no person; the site goes live to anyone on the web, and the call runs when made unless the customer\'s own control rules hold it for a person.'),
  stack_website_remove_hostname: row('delete', 'none'),
  stack_website_resume: row('setting', 'none'),
  stack_website_set_prices: row('money', 'customer_rules_only', 'It only sets what visitors pay into the agent\'s own wallet to read a path, at prices the agent sets; the call runs when made unless the customer\'s own control rules hold it for a person.'),
  stack_website_suspend: row('setting', 'none', OWNER_ONLY_NARROWS),
  stack_website_upload_link: row('send', 'customer_rules_only'),
  stack_workspace_read_file: row('workspace', 'customer_rules_only'),
  stack_workspace_run: row('workspace', 'customer_rules_only'),
  stack_workspace_save_file: row('workspace', 'customer_rules_only'),
  stack_workspace_write_file: row('workspace', 'customer_rules_only'),
};

/**
 * The sentence the directory profile appends to a tool's description, or undefined for a tool with no row. `rows` is
 * this table with the rows a module brings for its own tools (`McpToolModule.directoryApproval`, `directoryApprovalOf`).
 */
export function directoryApprovalSentence(
  toolName: string,
  rows: Readonly<Record<string, ToolApprovalRow>> = TOOL_APPROVAL,
): string | undefined {
  const entry = Object.hasOwn(rows, toolName) ? rows[toolName] : undefined;
  if (!entry) return undefined;
  return entry.text ?? APPROVAL_SENTENCES[entry.approval];
}

/** The names of the tools that move money, in name order: what a ChatGPT session is not listed. */
export function toolsThatMoveMoney(): readonly string[] {
  return Object.entries(TOOL_APPROVAL)
    .filter(([, entry]) => entry.movesMoney)
    .map(([name]) => name)
    .sort();
}
