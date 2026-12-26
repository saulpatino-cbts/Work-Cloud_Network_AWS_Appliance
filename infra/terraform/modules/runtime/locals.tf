locals {
  # Dev deletes secrets immediately (0-day recovery window) so a teardown +
  # redeploy does not collide with a soft-deleted same-named secret. Prod keeps
  # the 30-day recovery window.
  recovery_window   = var.environment == "dev" ? 0 : 30
  dockerhub_enabled = var.dockerhub_username != ""

  # Stored in the previous-keys secret while it holds no keys (AWS #181).
  # Secrets Manager needs a value; this one can never parse as a key, and
  # scripts/ci/refuse_credential_keyring_plan.py reads it as an empty list.
  credential_keys_previous_none = "none"

  # ── Origin-verify slots (AWS ARCH-13) ──────────────────────────────────────
  # Two independently generated secrets exist at all times. The ALB accepts
  # both; CloudFront sends exactly one of them (the root picks the active
  # slot). Rotation is therefore two ordinary applies with no overlap window to
  # get wrong and no moment when the value CloudFront sends is not already
  # accepted at the ALB — see README, "Rotating the origin-verify secret".
  origin_verify_slots = toset(["a", "b"])
}
