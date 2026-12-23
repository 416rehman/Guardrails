// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { useRef } from "react";
import { QueryClient, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ConnectApiError,
  api,
  fetchBffAuthMethods,
  fetchBffSession,
  getApiToken,
  listPasskeys,
  type BffAuthMethods,
  type BffSessionInfo,
  type OperatorStateResponse,
  type TrustedKeyInfo,
  type WebAuthnCredentialInfo,
} from "@grdr/api";

export const OPERATOR_SCOPE = "operator" as const;

export const operatorQueryKeys = {
  all: [OPERATOR_SCOPE] as const,
  session: () => [OPERATOR_SCOPE, "session"] as const,
  deploymentPrefix: () => [OPERATOR_SCOPE, "deployment"] as const,
  deployment: (sessionKey: string) => [OPERATOR_SCOPE, "deployment", sessionKey] as const,
};

interface ResolvedOperatorSession {
  kind: "authenticated";
  signIn: "browser" | "bearer";
  session: BffSessionInfo | null;
  passkeys: WebAuthnCredentialInfo[];
  sessionKey: string;
  unauthenticatedSentence: string;
  checkAuthMethodsOn401: boolean;
}

type OperatorSessionOutcome =
  | { kind: "unauthenticated"; authMethods: BffAuthMethods | null; statusSentence: string }
  | ResolvedOperatorSession;

type OperatorDeploymentOutcome =
  | { kind: "ok"; data: OperatorDeploymentData | null }
  | { kind: "unauthenticated"; authMethods: BffAuthMethods | null; statusSentence: string }
  | { kind: "error"; message: string; staleDeployment?: OperatorDeploymentData | null };

export interface OperatorDeploymentData {
  health: Awaited<ReturnType<typeof api.getDeploymentHealth>>;
  keys: TrustedKeyInfo[];
  operatorState: OperatorStateResponse;
}

export interface OperatorSnapshot extends OperatorDeploymentData {
  signIn: "browser" | "bearer";
  session: BffSessionInfo | null;
  passkeys: WebAuthnCredentialInfo[];
}

export interface OperatorSessionSnapshot {
  signIn: "browser" | "bearer";
  session: BffSessionInfo | null;
  passkeys: WebAuthnCredentialInfo[];
  deployment: OperatorDeploymentData | null;
}

export type OperatorLoadPhase =
  | { kind: "loading" }
  | { kind: "unauthenticated"; authMethods: BffAuthMethods | null; statusSentence: string }
  | { kind: "ready"; data: OperatorSessionSnapshot }
  | { kind: "error"; message: string; staleData?: OperatorSessionSnapshot };

const READ_ROLES = ["platform-operator", "gitops-operator", "platform-observer"];

export function createOperatorQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: false,
        refetchOnWindowFocus: false,
        staleTime: 5_000,
      },
    },
  });
}

function isUnauthenticatedError(err: unknown): boolean {
  if (err instanceof ConnectApiError) {
    return err.code === "http_401" || err.code === "unauthenticated";
  }
  if (err instanceof Error) {
    const lower = err.message.toLowerCase();
    return lower.includes("401") || lower.includes("unauthorized") || lower.includes("unauthenticated");
  }
  return false;
}

function isPermissionDeniedError(err: unknown): boolean {
  return err instanceof ConnectApiError && (err.code === "http_403" || err.code === "permission_denied");
}

function hasDeploymentReadScope(session: BffSessionInfo | null): boolean {
  if (!session) return true;
  return session.account.roles.some((role) => READ_ROLES.includes(role));
}

function buildStatusSentence(methods: BffAuthMethods | null): string {
  if (methods?.bootstrap_available) {
    return "Server started. Register the first operator passkey to administer this deployment.";
  }
  return "Operator plane is running. Sign in to administer this deployment.";
}

async function loadProtectedData(session: BffSessionInfo | null): Promise<OperatorDeploymentData | null> {
  if (!hasDeploymentReadScope(session)) {
    return null;
  }
  try {
    const [health, keys, operatorState] = await Promise.all([
      api.getDeploymentHealth(),
      api.listDeploymentKeys(),
      api.getOperatorState(),
    ]);
    return { health, keys, operatorState };
  } catch (err) {
    if (isPermissionDeniedError(err)) {
      return null;
    }
    throw err;
  }
}

export function useOperatorSnapshotQueries(): {
  phase: OperatorLoadPhase;
  invalidateAll: () => Promise<void>;
  invalidateDeployment: () => Promise<void>;
} {
  const queryClient = useQueryClient();
  const lastReadyRef = useRef<{ sessionKey: string; data: OperatorDeploymentData | null } | undefined>(
    undefined,
  );

  const sessionQuery = useQuery<OperatorSessionOutcome>({
    queryKey: operatorQueryKeys.session(),
    queryFn: async ({ signal }): Promise<OperatorSessionOutcome> => {
      if (getApiToken()) {
        return {
          kind: "authenticated",
          signIn: "bearer",
          session: null,
          passkeys: [],
          sessionKey: "bearer:token",
          unauthenticatedSentence: "Dedicated operator token was rejected. Sign in or provide a valid token.",
          checkAuthMethodsOn401: true,
        };
      }

      const probe = await fetchBffSession(signal);
      if (probe.status === "unauthenticated") {
        lastReadyRef.current = undefined;
        const authMethods = await fetchBffAuthMethods(signal);
        return {
          kind: "unauthenticated",
          authMethods,
          statusSentence: buildStatusSentence(authMethods),
        };
      }

      if (probe.status === "authenticated") {
        const passkeys = await listPasskeys().catch(() => [] as WebAuthnCredentialInfo[]);
        return {
          kind: "authenticated",
          signIn: "browser",
          session: probe.session,
          passkeys,
          sessionKey: `browser:${probe.session.account.id}`,
          unauthenticatedSentence: "",
          checkAuthMethodsOn401: true,
        };
      }

      return {
        kind: "authenticated",
        signIn: "bearer",
        session: null,
        passkeys: [],
        sessionKey: "bearer:fallback",
        unauthenticatedSentence: "Operator plane requires a dedicated operator token.",
        checkAuthMethodsOn401: false,
      };
    },
  });

  const authenticatedSession =
    sessionQuery.data?.kind === "authenticated" ? sessionQuery.data : null;

  const deploymentQuery = useQuery<OperatorDeploymentOutcome>({
    queryKey: operatorQueryKeys.deployment(authenticatedSession?.sessionKey ?? ""),
    enabled: authenticatedSession !== null,
    queryFn: async (): Promise<OperatorDeploymentOutcome> => {
      if (!authenticatedSession) {
        return { kind: "ok", data: null };
      }
      try {
        const data = await loadProtectedData(authenticatedSession.session);
        lastReadyRef.current = { sessionKey: authenticatedSession.sessionKey, data };
        return { kind: "ok", data };
      } catch (err) {
        if (isUnauthenticatedError(err)) {
          lastReadyRef.current = undefined;
          const authMethods = authenticatedSession.checkAuthMethodsOn401
            ? await fetchBffAuthMethods()
            : null;
          return {
            kind: "unauthenticated",
            authMethods,
            statusSentence: authMethods
              ? buildStatusSentence(authMethods)
              : authenticatedSession.unauthenticatedSentence,
          };
        }
        const staleDeployment =
          lastReadyRef.current?.sessionKey === authenticatedSession.sessionKey
            ? lastReadyRef.current.data
            : undefined;
        return {
          kind: "error",
          message: err instanceof Error ? err.message : "Failed to load operator state",
          staleDeployment,
        };
      }
    },
  });

  let phase: OperatorLoadPhase;
  if (sessionQuery.isPending || !sessionQuery.data) {
    phase = { kind: "loading" };
  } else if (sessionQuery.data.kind === "unauthenticated") {
    phase = sessionQuery.data;
  } else if (deploymentQuery.isPending || !deploymentQuery.data) {
    phase = { kind: "loading" };
  } else if (deploymentQuery.data.kind === "unauthenticated") {
    phase = deploymentQuery.data;
  } else if (deploymentQuery.data.kind === "error") {
    const staleData =
      deploymentQuery.data.staleDeployment !== undefined
        ? {
            signIn: sessionQuery.data.signIn,
            session: sessionQuery.data.session,
            passkeys: sessionQuery.data.passkeys,
            deployment: deploymentQuery.data.staleDeployment,
          }
        : undefined;
    phase = { kind: "error", message: deploymentQuery.data.message, staleData };
  } else {
    phase = {
      kind: "ready",
      data: {
        signIn: sessionQuery.data.signIn,
        session: sessionQuery.data.session,
        passkeys: sessionQuery.data.passkeys,
        deployment: deploymentQuery.data.data,
      },
    };
  }

  return {
    phase,
    invalidateAll: () => queryClient.invalidateQueries({ queryKey: operatorQueryKeys.all }),
    invalidateDeployment: () =>
      queryClient.invalidateQueries({ queryKey: operatorQueryKeys.deploymentPrefix() }),
  };
}
