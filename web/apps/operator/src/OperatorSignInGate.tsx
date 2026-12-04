// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useState } from "react";
import {
  bootstrapOperatorPasskey,
  getApiToken,
  setApiToken,
  signInWithPasskey,
  type BffAuthMethods,
} from "@grdr/api";
import { Banner, Button, Card, GrdrIcon, Heading, HStack, Text, TextInput, VStack } from "@grdr/ui";
import { detectPlatformPasskeyLabel } from "./operatorFormat";

type GateActionPhase =
  | { kind: "idle" }
  | { kind: "busy" }
  | { kind: "error"; message: string };

export function OperatorSignInGate({
  statusSentence,
  authMethods,
  onSignedIn,
}: {
  statusSentence: string;
  authMethods: BffAuthMethods | null;
  onSignedIn: () => Promise<void>;
}) {
  const [bootstrapToken, setBootstrapToken] = useState("");
  const [operatorToken, setOperatorToken] = useState(() => getApiToken());
  const [showTokenForm, setShowTokenForm] = useState(() => !authMethods || (!authMethods.bootstrap_available && !authMethods.passkey_login && !authMethods.oidc && !authMethods.saml));
  const [phase, setPhase] = useState<GateActionPhase>({ kind: "idle" });
  const passkeyName = detectPlatformPasskeyLabel();

  async function handleBootstrap() {
    setPhase({ kind: "busy" });
    try {
      await bootstrapOperatorPasskey(bootstrapToken);
      setBootstrapToken("");
      setPhase({ kind: "idle" });
      await onSignedIn();
    } catch (err) {
      setPhase({
        kind: "error",
        message: err instanceof Error ? err.message : "Could not complete first operator passkey registration.",
      });
    }
  }

  async function handlePasskeySignIn() {
    setPhase({ kind: "busy" });
    try {
      await signInWithPasskey();
      setPhase({ kind: "idle" });
      await onSignedIn();
    } catch (err) {
      setPhase({
        kind: "error",
        message: err instanceof Error ? err.message : "Passkey sign-in failed.",
      });
    }
  }

  async function handleTokenSubmit() {
    setApiToken(operatorToken);
    setPhase({ kind: "idle" });
    await onSignedIn();
  }

  async function handleClearToken() {
    setOperatorToken("");
    setApiToken("");
    setPhase({ kind: "idle" });
    await onSignedIn();
  }

  return (
    <div className="operator-auth-main">
      <div className="operator-auth-card">
        <VStack gap={4}>
          <VStack gap={1}>
            <Heading level={1}>Operator sign-in</Heading>
            <Text color="secondary">{statusSentence}</Text>
          </VStack>

          {phase.kind === "error" && (
            <Banner status="error" title={phase.message} collapsible={false} role="alert" />
          )}

          {authMethods?.bootstrap_available && (
            <Card padding={4}>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleBootstrap();
                }}
              >
                <VStack gap={3}>
                  <VStack gap={1}>
                    <Heading level={2}>Register the first operator</Heading>
                    <Text size="sm" color="secondary">
                      Paste the single-use token printed on server startup to enroll {passkeyName}.
                    </Text>
                  </VStack>
                  <TextInput
                    label="Bootstrap token"
                    type="password"
                    placeholder="Paste bootstrap token"
                    value={bootstrapToken}
                    onChange={setBootstrapToken}
                    data-agent-secret="true"
                    autoComplete="off"
                    width="100%"
                  />
                  <HStack gap={2} align="center">
                    <Button
                      variant="primary"
                      size="md"
                      type="submit"
                      icon={<GrdrIcon name="key-round" size={14} />}
                      label="Register the first operator"
                      isDisabled={phase.kind === "busy" || bootstrapToken.trim() === ""}
                    />
                  </HStack>
                </VStack>
              </form>
            </Card>
          )}

          {(authMethods?.passkey_login || authMethods?.oidc || authMethods?.saml) && (
            <Card padding={4}>
              <VStack gap={3}>
                <Heading level={2}>Sign in to operator plane</Heading>
                <div className="op-actions-row">
                  {authMethods.passkey_login && (
                    <Button
                      variant="primary"
                      size="md"
                      icon={<GrdrIcon name="key-round" size={14} />}
                      label="Sign in with passkey"
                      isDisabled={phase.kind === "busy"}
                      onClick={() => void handlePasskeySignIn()}
                    />
                  )}
                  {authMethods.oidc && (
                    <Button
                      variant="secondary"
                      size="md"
                      icon={<GrdrIcon name="lock" size={14} />}
                      label="Sign in with OIDC"
                      isDisabled={phase.kind === "busy"}
                      onClick={() => window.location.assign("/auth/login")}
                    />
                  )}
                  {authMethods.saml && (
                    <Button
                      variant="secondary"
                      size="md"
                      icon={<GrdrIcon name="lock" size={14} />}
                      label="Sign in with SAML"
                      isDisabled={phase.kind === "busy"}
                      onClick={() => window.location.assign("/auth/saml/login")}
                    />
                  )}
                </div>
              </VStack>
            </Card>
          )}

          <Card padding={3}>
            <VStack gap={2}>
              <HStack justify="between" align="center">
                <Text size="sm" weight="semibold">Dedicated operator token</Text>
                <Button
                  size="sm"
                  variant="ghost"
                  label={showTokenForm ? "Hide token entry" : "Use dedicated token"}
                  onClick={() => setShowTokenForm((prev) => !prev)}
                />
              </HStack>
              {showTokenForm && (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    void handleTokenSubmit();
                  }}
                >
                  <VStack gap={2}>
                    <Text size="sm" color="secondary">
                      Use a dedicated operator credential from the deployment host for CLI or recovery access.
                    </Text>
                    <div className="op-token-row">
                      <div className="op-token-input">
                        <TextInput
                          label="Operator token"
                          type="password"
                          placeholder="Paste dedicated operator token"
                          value={operatorToken}
                          onChange={setOperatorToken}
                          data-agent-secret="true"
                          autoComplete="off"
                          width="100%"
                        />
                      </div>
                      <Button label="Apply token" type="submit" variant="secondary" size="sm" />
                      {getApiToken() && (
                        <Button
                          label="Clear token"
                          variant="ghost"
                          size="sm"
                          onClick={() => void handleClearToken()}
                        />
                      )}
                    </div>
                  </VStack>
                </form>
              )}
            </VStack>
          </Card>
        </VStack>
      </div>
    </div>
  );
}
