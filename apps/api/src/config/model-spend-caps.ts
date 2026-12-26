import { ANTHROPIC_MONTHLY_SPEND_CAP_DEFAULT_CENTS, BEDROCK_SPEND_CAP_DEFAULT_CENTS } from '@stack/shared';
import type { ModelMonthlyCaps } from '@stack/vault';

/**
 * The monthly cap on some operators' own Anthropic key, set by the deployment's operator in the API's environment and
 * counted by the model gateway (`LlmUsageService.spendCapFor`): every call on such a key reserves its worst case before
 * it is sent and counts its real cost after, and a call the month's cap has no room for is refused with 402
 * `PROVIDER_SPEND_CAP_REACHED`, with nothing sent. It is what keeps a prepaid Anthropic credit from running into a card
 * charge; the machine that runs the agent has no say in it.
 *
 *   MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS  the operators (op_..., comma separated) whose Anthropic key is capped; empty
 *                                          or unset: none is
 *   MODEL_MONTHLY_CAP_ANTHROPIC_CENTS      the cap for each of them, in whole cents per calendar month (UTC); 45000
 *                                          ($450) when unset
 *   MODEL_BEDROCK_OPERATORS                the operators (op_..., comma separated) that may use Claude on Amazon
 *                                          Bedrock at all: connect a Bedrock key, call the gateway's Bedrock route,
 *                                          each key held to the lifetime cap (BEDROCK_SPEND_CAP_DEFAULT_CENTS). Bedrock
 *                                          is STACK's own, not offered to customers; empty or unset: nobody, and for
 *                                          every operator Bedrock is an unknown provider
 *
 * A value that cannot be read stops the boot rather than leave a key without the cap it was meant to have.
 */
export function readModelMonthlyCaps(env: Record<string, string | undefined>): ModelMonthlyCaps {
  const bedrockOperatorIds = readOperatorIds(env, 'MODEL_BEDROCK_OPERATORS');
  const bedrock = bedrockOperatorIds.length > 0 ? { bedrockOperatorIds: new Set(bedrockOperatorIds) } : {};
  const operatorsText = env['MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS']?.trim() ?? '';
  const centsText = env['MODEL_MONTHLY_CAP_ANTHROPIC_CENTS']?.trim() ?? '';
  if (operatorsText === '') {
    if (centsText !== '') {
      throw new Error('[BOOT] MODEL_MONTHLY_CAP_ANTHROPIC_CENTS is set without MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS, so it would cap no key');
    }
    return bedrock;
  }
  const operatorIds = readOperatorIds(env, 'MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS');
  let capCents = ANTHROPIC_MONTHLY_SPEND_CAP_DEFAULT_CENTS;
  if (centsText !== '') {
    if (!/^\d{1,9}$/.test(centsText)) {
      throw new Error('[BOOT] MODEL_MONTHLY_CAP_ANTHROPIC_CENTS is a whole number of cents, such as 45000 for $450');
    }
    capCents = Number(centsText);
  }
  return { ...bedrock, anthropic: { operatorIds: new Set(operatorIds), capCents } };
}

/** A comma-separated list of operator ids; empty or unset is none, anything that is not an operator id stops the boot. */
function readOperatorIds(env: Record<string, string | undefined>, name: string): string[] {
  const operatorIds = (env[name]?.trim() ?? '').split(',').map((id) => id.trim()).filter((id) => id !== '');
  for (const id of operatorIds) {
    if (!/^op_[A-Za-z0-9_-]{1,64}$/.test(id)) {
      throw new Error(`[BOOT] ${name} is a comma-separated list of operator ids (op_...)`);
    }
  }
  return operatorIds;
}

/**
 * The boot's word on each spend cap, one fixed line each, so a deployment that meant to cap a key and does not is seen in
 * its first lines: each is on only for the operators it names, and says off when it names none (for Bedrock, off means
 * nobody can use it). Operator ids are not secrets.
 */
export function spendCapBootLines(caps: ModelMonthlyCaps): string[] {
  const anthropic = caps.anthropic;
  const bedrock = caps.bedrockOperatorIds;
  return [
    bedrock && bedrock.size > 0
      ? `[BOOT] spend cap bedrock: on, ${BEDROCK_SPEND_CAP_DEFAULT_CENTS} cents over each key's lifetime, for ${[...bedrock].sort().join(', ')}; Bedrock is refused to every other operator`
      : '[BOOT] spend cap bedrock: off, MODEL_BEDROCK_OPERATORS names no operator, so Bedrock is refused to every operator',
    anthropic && anthropic.operatorIds.size > 0
      ? `[BOOT] spend cap anthropic: on, ${anthropic.capCents} cents a calendar month (UTC), for ${[...anthropic.operatorIds].sort().join(', ')}`
      : '[BOOT] spend cap anthropic: off, MODEL_MONTHLY_CAP_ANTHROPIC_OPERATORS names no operator',
  ];
}
