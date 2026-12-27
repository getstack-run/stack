# Changelog: STACK MCP Tool Definitions

This specification follows semantic versioning applied to the tool catalog (see section 9 of the specification). `tools.json` is regenerated from the code with every change; this file records what a client or integrator needs to know.

## Unreleased

An addition. No tool is removed or renamed.

- Added: `stack_submit_account_text_registration` and `stack_get_account_text_registration`, the registration US carriers want before a customer's AgentPhone numbers may text the US and Canada. For US residents and US businesses only; a one-time fee, after a person's approval. A ChatGPT session, or one whose client cannot be identified, is not listed `stack_submit_account_text_registration`, which asks for a business's US tax number.
- Changed: the descriptions of `stack_send_account_sms` and `stack_place_account_call` say an AgentPhone number texts the US and Canada once registered.
- Added: `stack_list_mail_domains`, `stack_connect_mail_domain` and `stack_verify_mail_domain`, the customer's own mail domains for agent inboxes: connect one, get the DNS records to publish, have them checked.
- Added: `inbox.name` on `stack_open_account` and `stack_add_account_piece`, the name in front of the @. `inbox.domain` may be left out when a name is given.

## 4.1.0 - 2026-12-24

An addition. No tool is removed or renamed and the new input is optional.

- Added: `for_checkout` on `stack_start_browser_session`: a free session, on a computer of its own, to pay at one site with the customer's own card. A ChatGPT session, or one whose client cannot be identified, is not offered it: such a session has no tool that pays.
- Changed: the descriptions of `stack_partner_create_account`, `stack_partner_list_accounts`, `stack_partner_get_account` and `stack_partner_release_account` say what `billing` reads when an account pays for itself.

## 4.0.0 - 2026-12-23

Tools are removed: a client that calls one of them has to change.

- Removed: the fourteen tools for jobs on STACK's own RentAHuman account: `stack_quote_rentahuman_job`, `stack_post_rentahuman_job`, `stack_list_rentahuman_jobs`, `stack_get_rentahuman_job`, `stack_list_rentahuman_applications`, `stack_decide_rentahuman_application`, `stack_list_rentahuman_conversations`, `stack_read_rentahuman_conversation`, `stack_message_rentahuman_worker`, `stack_list_rentahuman_submissions`, `stack_review_rentahuman_submission`, `stack_pay_rentahuman_worker`, `stack_cancel_rentahuman_job` and `stack_return_rentahuman_unused_funds`. Hiring people runs as a paid tool (`stack_run_account_tool`, provider `rentahuman`).
- Unchanged: `stack_get_rentahuman`, the customer's own connected RentAHuman key, and `stack_service_tools` and `stack_service_call_tool`, which call RentAHuman through it.

## 3.3.0 - 2026-12-19

A change to the directory profile as a ChatGPT session, or one whose client cannot be identified, sees it, and new brain titles. No tool is removed or renamed.

- Changed: such a session is no longer listed `stack_refresh_passport`, `stack_verify_passport`, `stack_delegate_passport`, `stack_verify_delivery_method`, `stack_proxy_request`, `stack_service_tools`, `stack_run_account_tool`, `stack_discover_account_tools`, `stack_inspect_account_tool`, `stack_call_openrouter` or `stack_invoke_skill`, nor any tool that cannot run without an agent's Passport. Their `directory_clients` name `claude` only.
- Changed: in such a session an optional `passport_token` is left out of every tool, which then acts as the signed-in owner; a token sent anyway is dropped.
- Changed: the titles of the four brain tools, in every profile, say what the brain is: `stack_brain_add` "Make drive files searchable", `stack_brain_remove` "Stop drive files being searchable", `stack_brain_search` "Search the account's searchable files", `stack_brain_list` "List the searchable drive files"; their descriptions say the brain is the drive files the account made searchable.

## 3.2.0 - 2026-11-29

An addition: an account can hold several phone numbers. No tool is removed or renamed and every new input is optional.

- Added: `stack_release_account_number` (`account_id` and exactly one of `number` and `piece_id`, the id of a number still being opened, which has no number yet), the owner's call that releases one phone number an account holds. Owner audience; an agent session does not list it.
- Added: `from` (an E.164 number the account holds) on `stack_send_account_sms`, `stack_place_account_call`, `stack_submit_account_toll_free_verification`, `stack_get_account_toll_free_verification`, `stack_get_call_voice`, `stack_set_call_voice` and `stack_resume_account_piece`. It may be left out only while the account holds exactly one usable number; with several the call is refused (`PHONE_NUMBER_REQUIRED`, listing them), and a number the account does not hold is refused (`PHONE_NUMBER_NOT_HELD`).
- Changed: the descriptions of `stack_list_accounts` and `stack_get_account` say the answer carries `phone_numbers`, every phone number the account holds.

## 3.1.0 - 2026-11-27

An addition to the directory profile. No tool is removed or renamed and no input changes.

- Added: every tool of the directory profile that is not read-only ends its directory description with one sentence that says how approval works for it (whether anything asks a person, whose card or balance is charged, who sets the payee and amount). The standard profile's text is unchanged. The speech tools (`stack_call_say`, `stack_call_set_voice`, `stack_meeting_say`, `stack_set_call_voice`, `stack_set_meeting_voice`) say that text is spoken only inside a live call or meeting and that no tool returns audio.
- Added: `directory_clients` on each directory tool in `tools.json`, `claude` and `chatgpt` where it is listed, from which the tool names a listing portal takes are read.
- Changed: a directory session whose client is ChatGPT, or cannot be identified, is no longer listed three more tools: `stack_post_rentahuman_job`, `stack_pay_rentahuman_worker` and `stack_service_call_tool`, which pay or can fund a job. Opening an account (`stack_open_account`, `stack_add_account_piece`) stays listed to ChatGPT. Claude is listed every tool.
- Changed: the description of `job_id` on the RentAHuman job tools and of `stack_quote_rentahuman_job`, `stack_review_rentahuman_submission` and `stack_get_rentahuman` no longer names a tool that a ChatGPT session is not listed.
- Added: `site` and `purpose` on `stack_start_browser_session`, and `governance_approval_id` on it, `stack_browser_navigate`, `stack_browser_act`, `stack_browser_upload`, `stack_place_account_call` and `stack_answer_account_call`, all optional. In a connector chat a person approves each browser task (its site and purpose) and each call placed or answered, unless that person turned on Trust my agents themselves; a navigation, action or upload on a site not approved for the task asks again for that exact origin, and a password, one-time code or key pressed into such a field is refused with a control link for the person to type it.
- Changed: a held action's refusal (`CONTROL_DENIED`, `review_required`) carries `approval_id` and `approval_url` beside the ref, and the RentAHuman job post and worker payment are held for a person on the approval page in a connector chat. The description of `stack_get_trust` and `stack_set_trust` names calls and browser tasks.
- Changed: the description of `stack_start_browser_session` says a session's time limit counts from when the browser is ready, not from the call, and the description of `stack_workspace_save_file` says the drive takes a file of any size within its per-file limit.
- Changed: the description of `stack_send_account_sms` says a text goes to a US number (texting is US only for now), where it named any country Twilio can reach. No input changes.
- Changed: the directory sentence of `stack_place_account_call`, `stack_answer_account_call`, `stack_start_browser_session` and the browser tools that ask per site says a person can approve in the chat, on the approval page, or in a chat app they linked to STACK (Telegram, Slack or text), and that approved there within about 25 seconds the call or task carries on by itself. No input changes.
- Fixed: this file and section 4 named `stack_join_rentahuman`, `stack_join_rentahuman_complete`, `stack_fund_rentahuman` and `stack_fund_rentahuman_complete` as directory money tools; they were removed in 3.0.0.

## 3.0.0 - 2026-11-25

A breaking change: four tools are removed.

- Removed: `stack_join_rentahuman`, `stack_join_rentahuman_complete`, `stack_fund_rentahuman` and `stack_fund_rentahuman_complete`. RentAHuman no longer offers the USDC sign-up and top-up they called, and both answered 410.
- Added: fourteen tools for jobs an agent posts and pays through STACK's own RentAHuman account, charged to the account's STACK balance: `stack_quote_rentahuman_job`, `stack_post_rentahuman_job`, `stack_list_rentahuman_jobs`, `stack_get_rentahuman_job`, `stack_list_rentahuman_applications`, `stack_decide_rentahuman_application`, `stack_list_rentahuman_conversations`, `stack_read_rentahuman_conversation`, `stack_message_rentahuman_worker`, `stack_list_rentahuman_submissions`, `stack_review_rentahuman_submission`, `stack_pay_rentahuman_worker`, `stack_cancel_rentahuman_job` and `stack_return_rentahuman_unused_funds`. Posting takes a required `idempotency_key`; cancelling and returning unused money are a preview, then a confirmation.
- Changed: the five tools that send and read letters and postcards (`stack_send_letter`, `stack_send_postcard`, `stack_check_mailing_address`, `stack_list_letters`, `stack_get_letter`) are listed for every open account, with or without a street address. A postcard to a US address goes with no sender when neither a return address nor a street address is given.
- Changed: a refused `stack_run_account_tool` says that the endpoint's input goes in `queryParams`, `body` and `pathParams`.

## 2.6.0 - 2026-11-23

An addition. No tool is removed or renamed and no input changes.

- Added: `stack_load_tools`, the tool that switches on a group of related tools for the rest of a session. A session of the standard profile lists a small core of its audience and the loader at first, and a group lists only what the audience and pieces rules of section 11 already list.
- Added: section 11 states the rules of loading on demand (what a new session lists, what loading lists and announces, that a loaded group stays loaded when the pieces change), and the `mcp-listing` suite of the conformance kit judges them (ML14 to ML16) and judges ML01 to ML05 and ML11 to ML13 on a session with every group loaded.

## 2.5.0 - 2026-11-20

An addition. No tool is removed or renamed, and every new input is optional.

- Added: `stack_update_agent` takes `name` and `description`, so an agent can be renamed and re-described. A name must be free among the account's agents that are not retired (a taken name is refused with a conflict); `description` may be `null` to clear it. Neither changes any authority and neither needs approval.

## 2.4.0 - 2026-11-20

An addition to the directory profile. No tool is removed or renamed and no input changes.

- Changed: the directory profile serves every tool of the standard profile except the platform-staff tools, with the same parameters, `passport_token` included. It served a subset before.
- Changed: a directory session whose client is ChatGPT, or cannot be identified, is not listed the tools that pay, buy, top up or move money, and a call to one is refused as an unknown tool. Every other directory session is listed them, and each money action is held for a person's approval every time, whatever the account's trust setting says.
- Changed: a directory sign-in carries the same scopes as the standard profile's default sign-in.

## 2.3.1 - 2026-11-11

A correction to descriptions. No tool or input changes.

- Changed: the descriptions of `allow_data_from` on `stack_grant_agent_access`, `stack_issue_passport` and `stack_setup_agent` say that an entry is a service, or one connection of a service written `service@<connection id>`, and that content read through one connection of a service needs such an entry before it may go out through another connection of the same service.

## 2.3.0 - 2026-11-10

An addition: a service can hold several connections, each with its own name. No tool is removed or renamed, and every new input is optional.

- Added: `stack_rename_connection`, the owner's call that renames one connection (`connection_id`, `connection_name`).
- Changed: `stack_proxy_request`, `stack_service_tools` and `stack_service_call_tool` take an optional `connection`, the name or id of the connection to use; it is needed only when the agent has more than one connection of the service. A call that needs it and does not carry it fails with `CONNECTION_AMBIGUOUS` and the names to choose from.
- Changed: `stack_connect_service` and `stack_create_connect_link` take an optional `connection_name`, and the connect link and the connections read back carry it. The directory profile's `stack_create_connect_link` keeps its reviewed shape.

## 2.2.0 - 2026-11-03

An addition, and a loosening of when a person has to say yes. No tool is removed or renamed.

- Added: `stack_add_mission_recipients`, the owner's call that adds recipients to a running Mission.
- Changed: `stack_register_agent`, `stack_dismiss_agent_warnings`, `stack_set_identity_settings` and `stack_set_service_requirement` ask for no approval; their `governance_approval_id` is deprecated and ignored.
- Changed: `stack_decide_intent` decides at once except for an intent that can move money, and accepts `governance_approval_id` on a rejection (ignored).
- Changed: `stack_create_connect_link`'s `custom` takes a name of up to 200 characters, a description of up to 2,000, up to 100 hosts and a `template`.
- Changed: `stack_audit_export` and `stack_download_signed_record` hand a result over 3 MB to the drive like any tool, and an agent's session lists `stack_download_signed_record`.
- Changed: the Mission tools' `recipients` and `recipient_pins` cover a recipient inside the URL, and `reply_to_message` may name an incoming call.

## 2.1.0 - 2026-10-31

A loosening of when a person has to say yes. No tool is added, removed or renamed and no input changes shape.

- Changed: `stack_register_agent` needs no approval, except when the registration starts the agent weaker than the defaults (`eval_traffic` or `is_synthetic` true, `llm_redact_pii` or `llm_inject_system_prompt` false, a lower `accountability_mode`, looser `credential_access`, a lower `twin_policy`), which a person approves. `stack_allow_skill` needs none, and neither does adding skills or widening `skill_access_mode` with `stack_update_agent` (every other widening still does). `governance_approval_id` stays an optional input of both: `stack_register_agent` forwards it for the registrations that ask, and `stack_allow_skill` ignores it (deprecated).
- Changed: `stack_place_making_order` is confirmed in the chat as well as on its approval page, and the confirmation names the supplier, product, quantity, destination city and country and amount.

## 2.0.0 - 2026-10-25

- Removed: `stack_partner_list_connections`, `stack_partner_get_connection` and `stack_partner_revoke_connection` (partner grants are gone).
- Renamed, with the tenants becoming partner-managed accounts: `stack_partner_create_tenant`, `stack_partner_list_tenants`, `stack_partner_get_tenant`, `stack_partner_revoke_tenant`, `stack_partner_create_tenant_webhook` and `stack_partner_issue_tenant_passport` are `stack_partner_create_account`, `stack_partner_list_accounts`, `stack_partner_get_account`, `stack_partner_revoke_account`, `stack_partner_create_account_webhook` and `stack_partner_issue_account_passport`. The parameter `tenant_id` is `account_id`; creating takes the required `external_ref` in place of `external_customer_id`.
- Added: `stack_clear_member_sso_binding`, which forgets the single sign-on link of one team member or of every member linked to one issuer; a person approves it in a browser. The directory profile withholds it.
- Added: `stack_partner_invite_customer`, `stack_partner_release_account`, `stack_partner_cancel_release`, `stack_partner_get_release` and `stack_partner_list_releases`. The directory profile serves the reads of accounts and releases and withholds everything that opens, closes, invites or releases.
- Added: `stack_list_sso_domains`, `stack_add_sso_domain`, `stack_verify_sso_domain` and `stack_remove_sso_domain`, the verified e-mail domains of single sign-on; a person approves adding one in a browser. The directory profile withholds all four.

## 1.1.1 - 2026-10-24

- Conformance (section 12): the `mcp-listing` suite of the conformance kit judges section 11. No tool, schema, annotation or rule changed.

## 1.1.0 - 2026-10-23

- Which tools a session lists (section 11): every tool in `tools.json` now says its `group`, who it is for (`audience`: `agent`, `owner` or `both`), the account `pieces` that list it and whether it is rarely used (`on_demand`). A server may list an agent only the tools that apply to who is connected and which pieces are on, sends `notifications/tools/list_changed` when that changes, and refuses a call to a tool the session does not list.
- The load-on-demand hint: a rarely used tool carries `_meta` `"anthropic/alwaysLoad": false` in the standard profile. The directory profile is unchanged.
- No tool was added, removed or renamed, and no input schema or annotation changed.

## 1.0.0 - 2026-10-21

Initial public release.

- The generated catalog of the standard profile and the directory profile, with titles, descriptions, input schemas and the three behaviour annotations for every tool.
- Naming, description, annotation and profile conventions.
- The governance-approval flow, the rule for secrets, and the result and error shapes.
- The generator and its drift check.
- Every tool says what answers its calls (`served_by`: `engine` or `network`).
