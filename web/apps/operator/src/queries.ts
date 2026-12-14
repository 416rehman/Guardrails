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
};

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
} {
  const queryClient = useQueryClient();
  const lastReadyRef = useRef<OperatorSessionSnapshot | undefined>(undefined);

  async function resolveSessionPhase(
    signIn: "browser" | "bearer",
    session: BffSessionInfo | null,
    loadAuthMethods: (() => Promise<BffAuthMethods | null>) | null,
    unauthenticatedSentence: string,
  ): Promise<OperatorLoadPhase> {
    try {
      const [deployment, passkeys] = await Promise.all([
        loadProtectedData(session),
        signIn === "browser" ? listPasskeys().catch(() => [] as WebAuthnCredentialInfo[]) : Promise.resolve([]),
      ]);
      const data: OperatorSessionSnapshot = {
        signIn,
        session,
        passkeys,
        deployment,
      };
      lastReadyRef.current = data;
      return { kind: "ready", data };
    } catch (err) {
      if (isUnauthenticatedError(err)) {
        const authMethods = loadAuthMethods ? await loadAuthMethods() : null;
        return {
          kind: "unauthenticated",
          authMethods,
          statusSentence: authMethods ? buildStatusSentence(authMethods) : unauthenticatedSentence,
        };
      }
      return {
        kind: "error",
        message: err instanceof Error ? err.message : "Failed to load operator state",
        staleData: lastReadyRef.current,
      };
    }
  }

  const query = useQuery<OperatorLoadPhase>({
    queryKey: operatorQueryKeys.all,
    queryFn: async ({ signal }): Promise<OperatorLoadPhase> => {
      const bearer = getApiToken();
      if (bearer) {
        return resolveSessionPhase(
          "bearer",
          null,
          () => fetchBffAuthMethods(signal),
          "Dedicated operator token was rejected. Sign in or provide a valid token.",
        );
      }

      const probe = await fetchBffSession(signal);
      if (probe.status === "unauthenticated") {
        const authMethods = await fetchBffAuthMethods(signal);
        return {
          kind: "unauthenticated",
          authMethods,
          statusSentence: buildStatusSentence(authMethods),
        };
      }

      if (probe.status === "authenticated") {
        return resolveSessionPhase("browser", probe.session, () => fetchBffAuthMethods(signal), "");
      }

      return resolveSessionPhase(
        "bearer",
        null,
        null,
        "Operator plane requires a dedicated operator token.",
      );
    },
  });

  const phase: OperatorLoadPhase = query.isPending
    ? { kind: "loading" }
    : (query.data ?? { kind: "loading" });

  return {
    phase,
    invalidateAll: () => queryClient.invalidateQueries({ queryKey: operatorQueryKeys.all }),
  };
}
