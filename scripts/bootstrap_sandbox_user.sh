#!/usr/bin/env bash
# Creates the scoped sandbox IAM user used to build and demo ZeroStanding.
# Run once with an ADMIN profile. Idempotent. Never prints the secret key.
#   ADMIN_PROFILE=<admin profile> SANDBOX_PROFILE=zs-sandbox ./scripts/bootstrap_sandbox_user.sh
set -euo pipefail

ADMIN_PROFILE="${ADMIN_PROFILE:-default}"
SANDBOX_PROFILE="${SANDBOX_PROFILE:-zs-sandbox}"
USER_NAME="zs-sandbox-deployer"
REGION="us-east-1"
DIR="$(cd "$(dirname "$0")/../infra/bootstrap" && pwd)"
export AWS_PROFILE="$ADMIN_PROFILE" AWS_DEFAULT_REGION="$REGION"

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
for f in "$DIR"/*.json; do sed "s/\${ACCOUNT_ID}/$ACCOUNT_ID/g" "$f" > "$TMP/$(basename "$f")"; done

put_policy() {  # name file
  local arn="arn:aws:iam::$ACCOUNT_ID:policy/$1"
  if aws iam get-policy --policy-arn "$arn" >/dev/null 2>&1; then
    # keep at most 5 versions: drop oldest non-default if needed
    local old; old="$(aws iam list-policy-versions --policy-arn "$arn" --query 'Versions[?!IsDefaultVersion]|[-1].VersionId' --output text)"
    [ "$(aws iam list-policy-versions --policy-arn "$arn" --query 'length(Versions)')" -ge 5 ] && aws iam delete-policy-version --policy-arn "$arn" --version-id "$old"
    aws iam create-policy-version --policy-arn "$arn" --policy-document "file://$2" --set-as-default >/dev/null
    echo "updated  $1"
  else
    aws iam create-policy --policy-name "$1" --policy-document "file://$2" \
      --description "ZeroStanding sandbox ($1)" >/dev/null
    echo "created  $1"
  fi
}

for p in ZS-Role-Boundary ZS-Deployer-Services ZS-Deployer-IAM ZS-Deployer-Guardrails; do
  put_policy "$p" "$TMP/$p.json"
done

if aws iam get-user --user-name "$USER_NAME" >/dev/null 2>&1; then echo "exists   user $USER_NAME"
else aws iam create-user --user-name "$USER_NAME" --tags Key=project,Value=zerostanding >/dev/null; echo "created  user $USER_NAME"; fi

for p in ZS-Deployer-Services ZS-Deployer-IAM ZS-Deployer-Guardrails; do
  aws iam attach-user-policy --user-name "$USER_NAME" --policy-arn "arn:aws:iam::$ACCOUNT_ID:policy/$p"
done

if aws configure get aws_access_key_id --profile "$SANDBOX_PROFILE" >/dev/null 2>&1; then
  echo "profile  $SANDBOX_PROFILE already configured; not creating a new key"
else
  [ "$(aws iam list-access-keys --user-name "$USER_NAME" --query 'length(AccessKeyMetadata)')" -ge 2 ] && { echo "user already has 2 keys; delete one first" >&2; exit 1; }
  read -r AK SK < <(aws iam create-access-key --user-name "$USER_NAME" --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text)
  aws configure set aws_access_key_id "$AK" --profile "$SANDBOX_PROFILE"
  aws configure set aws_secret_access_key "$SK" --profile "$SANDBOX_PROFILE"
  aws configure set region "$REGION" --profile "$SANDBOX_PROFILE"
  unset AK SK
  echo "created  access key -> ~/.aws/credentials [$SANDBOX_PROFILE]"
fi
echo "done. verify: aws sts get-caller-identity --profile $SANDBOX_PROFILE"
