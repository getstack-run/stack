import { and, eq } from 'drizzle-orm';
import { GOVERNANCE_CHAT_APP_REVIEW_SECTIONS, controlReviews, type Database } from '@stack/shared';

/**
 * Whether a control review is a held send a chat app may decide, read inside the deciding transaction: pending, of this
 * operator, with no amount and no payment surface, and held by a rule section a chat app may carry
 * (`GOVERNANCE_CHAT_APP_REVIEW_SECTIONS`). A held payment, any other review and a review that is gone all answer false.
 */
export async function isChatApprovableHeldSend(
  tx: Parameters<Parameters<Database['transaction']>[0]>[0],
  operatorId: string,
  reviewId: string,
): Promise<boolean> {
  const [review] = await tx
    .select({
      status: controlReviews.status,
      rule_section: controlReviews.rule_section,
      amount_cents: controlReviews.amount_cents,
      payment_surface: controlReviews.payment_surface,
    })
    .from(controlReviews)
    .where(and(eq(controlReviews.id, reviewId), eq(controlReviews.operator_id, operatorId)))
    .limit(1);
  return review !== undefined
    && review.status === 'pending'
    && review.amount_cents === null
    && review.payment_surface === null
    && GOVERNANCE_CHAT_APP_REVIEW_SECTIONS.has(review.rule_section);
}
