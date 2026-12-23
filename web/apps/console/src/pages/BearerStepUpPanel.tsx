// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useEffect, useState } from "react";
import { requestStepUpChallenge, sha256Hex } from "@grdr/api";
import { Quoted } from "@grdr/kit";
import { Banner, Button, HStack, Text, TextInput, VStack } from "@grdr/ui";

export interface BearerStepUpPanelProps {
  requestPath: string;
  requestBody: unknown;
  challenge: string;
  proof: string;
  busy: boolean;
  bannerTitle?: string;
  bannerDescription?: string;
  onChangeChallenge: (challenge: string) => void;
  onChangeProof: (proof: string) => void;
  onChallengeIssued?: (challenge: string) => void;
}

export function BearerStepUpPanel({
  requestPath,
  requestBody,
  challenge,
  proof,
  busy,
  bannerTitle = "Signed challenge proof required for bearer-token step-up",
  bannerDescription = "Request a challenge from POST /v1/step-up:challenge and sign it with your approval key, or sign in via browser passkey.",
  onChangeChallenge,
  onChangeProof,
  onChallengeIssued,
}: BearerStepUpPanelProps) {
  const [bodySha256, setBodySha256] = useState("");
  const [requesting, setRequesting] = useState(false);
  const [challengeError, setChallengeError] = useState<string | null>(null);

  const requestJson = JSON.stringify(requestBody);

  useEffect(() => {
    let active = true;
    void sha256Hex(requestJson)
      .then((hash) => {
        if (active) setBodySha256(hash);
      })
      .catch(() => {
        if (active) setBodySha256("");
      });
    return () => {
      active = false;
    };
  }, [requestJson]);

  async function handleRequestChallenge() {
    setRequesting(true);
    setChallengeError(null);
    try {
      const issued = await requestStepUpChallenge();
      if (onChallengeIssued) {
        onChallengeIssued(issued.challenge);
      } else {
        onChangeChallenge(issued.challenge);
        onChangeProof("");
      }
    } catch (err) {
      setChallengeError(
        err instanceof Error ? err.message : "Could not request step-up challenge.",
      );
    } finally {
      setRequesting(false);
    }
  }

  return (
    <VStack gap={2}>
      <Banner
        status="info"
        title={bannerTitle}
        description={bannerDescription}
        collapsible={false}
      />
      {challengeError ? (
        <Banner status="error" title={challengeError} collapsible={false} />
      ) : null}
      <VStack gap={1}>
        <HStack gap={2} align="center" wrap="wrap">
          <Button
            variant="secondary"
            size="sm"
            label={requesting ? "Requesting challenge..." : "Request step-up challenge"}
            isDisabled={busy || requesting}
            onClick={() => void handleRequestChallenge()}
          />
          <Quoted text={`POST ${requestPath}`} />
        </HStack>
        {bodySha256 ? (
          <VStack gap={1}>
            <Text size="sm" color="secondary">
              Body SHA-256:
            </Text>
            <Quoted text={bodySha256} />
          </VStack>
        ) : null}
      </VStack>
      <TextInput
        label="Step-up challenge (X-Grdr-Step-Up-Challenge)"
        autoComplete="off"
        value={challenge}
        onChange={onChangeChallenge}
        placeholder="Request a challenge or paste nonce from POST /v1/step-up:challenge"
      />
      <TextInput
        label="Step-up signature proof (X-Grdr-Step-Up-Proof)"
        autoComplete="off"
        value={proof}
        onChange={onChangeProof}
        placeholder="Paste Ed25519 signature over <principal>|<challenge>|POST|<path>||<body_sha256>"
        description="Signed with domain grdr.step-up.v1 using your registered approval key."
      />
    </VStack>
  );
}
