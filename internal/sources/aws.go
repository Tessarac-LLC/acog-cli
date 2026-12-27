// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package sources

import (
	"context"
	"errors"
	"fmt"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// awsWebIdentityToken calls STS GetWebIdentityToken with the caller's ambient
// credentials (instance profile, ECS task role, Lambda role, …). The token is
// signed ES384 and lives 5 minutes. STS refuses this call on its global
// endpoint, so a region must be configured.
func awsWebIdentityToken(ctx context.Context, audience string) (string, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return "", fmt.Errorf("load AWS configuration: %w", err)
	}
	if cfg.Region == "" {
		return "", errors.New("no AWS region configured (set AWS_REGION): GetWebIdentityToken is not served by the global STS endpoint")
	}
	out, err := sts.NewFromConfig(cfg).GetWebIdentityToken(ctx, &sts.GetWebIdentityTokenInput{
		Audience:         []string{audience},
		SigningAlgorithm: awssdk.String("ES384"),
		DurationSeconds:  awssdk.Int32(300),
	})
	if err != nil {
		return "", fmt.Errorf("STS GetWebIdentityToken (is IAM outbound identity federation enabled for the account?): %w", err)
	}
	if out.WebIdentityToken == nil {
		return "", errors.New("STS GetWebIdentityToken returned no token")
	}
	return *out.WebIdentityToken, nil
}
