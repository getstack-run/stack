import type { KmsService, PassportRotationSettings, PassportSuccessorSealer } from '@stack/vault';

/** The two rotation settings, read once at boot. A value that is not one of the named ones refuses to start. */
export function passportRotationFromEnv(values: {
  PASSPORT_ROTATION_MODE: string;
  PASSPORT_TOKEN_EXCHANGE_EXPIRED: string;
}): PassportRotationSettings {
  const mode = values.PASSPORT_ROTATION_MODE.trim();
  if (mode !== 'observe' && mode !== 'enforce') {
    throw new Error('PASSPORT_ROTATION_MODE must be observe or enforce');
  }
  const expired = values.PASSPORT_TOKEN_EXCHANGE_EXPIRED.trim();
  if (expired !== 'refuse' && expired !== 'allow') {
    throw new Error('PASSPORT_TOKEN_EXCHANGE_EXPIRED must be refuse or allow');
  }
  return { mode, tokenExchangeRefusesExpired: expired === 'refuse' };
}

/**
 * Seals a refresh's successor as a KMS envelope bound to the operator, the purpose and the jti it replaced, so a
 * sealed token can be opened only for the refresh it answers.
 */
export function kmsSuccessorSealer(kms: Pick<KmsService, 'encrypt' | 'decrypt'>): PassportSuccessorSealer {
  const context = (operatorId: string, sourceJti: string) => ({
    operator_id: operatorId,
    purpose: 'passport_successor',
    jti: sourceJti,
  });
  return {
    async seal({ operatorId, sourceJti, token }) {
      return (await kms.encrypt(token, context(operatorId, sourceJti))).ciphertext;
    },
    open({ operatorId, sourceJti, sealed }) {
      return kms.decrypt(sealed, context(operatorId, sourceJti));
    },
  };
}
