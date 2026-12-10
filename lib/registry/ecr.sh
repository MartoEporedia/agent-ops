# shellcheck shell=bash
# Registry backend ecr (sourced by ops-scan): Amazon ECR of one account and region.
# Credentials: the AWS CLI default chain (ECS/Fargate task role, EC2 instance profile,
# AWS_PROFILE). Needed: ecr:DescribeRepositories, ecr:DescribeImages,
# ecr:GetAuthorizationToken, ecr:BatchGetImage, ecr:GetDownloadUrlForLayer.
#   OPS_SCAN_ECR_REGION  region (default: AWS_REGION / AWS_DEFAULT_REGION)
registry_ecr() {
  local region="${OPS_SCAN_ECR_REGION:-${AWS_REGION:-${AWS_DEFAULT_REGION:-}}}" name uri host
  [[ "$region" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]] || { echo "OPS_SCAN_ECR_REGION not set or not a region: '$region'" >&2; return 1; }
  aws ecr describe-repositories --region "$region" --output json > "$TMP/ecr-repos.json" || return 1
  host=""
  while IFS=$'\t' read -r name uri; do
    host="${uri%%/*}"
    reg_wanted "$uri" || continue
    aws ecr describe-images --region "$region" --repository-name "$name" --filter tagStatus=TAGGED \
      --output json > "$TMP/ecr-images.json" || return 1
    # newest pushes first; one line per digest, labelled with its first tag
    jq -r --arg uri "$uri" --argjson n "$REG_LATEST" '
      [.imageDetails[]? | select((.imageTags // []) | length > 0)]
      | sort_by(.imagePushedAt | tostring) | reverse | .[:$n][]
      | [("\($uri)@\(.imageDigest)"), ("\($uri):\(.imageTags | sort | .[0])")] | @tsv' \
      "$TMP/ecr-images.json" | while IFS=$'\t' read -r ref label; do reg_image ecr "$ref" "$label"; done
  done < <(jq -r '.repositories[]? | [.repositoryName, .repositoryUri] | @tsv' "$TMP/ecr-repos.json")
  [[ -n "$host" ]] || return 0   # no repositories: nothing to log in to
  # the password goes from the CLI to the auth file through a pipe, never on a command line
  aws ecr get-login-password --region "$region" | reg_auth "$host" AWS
}
