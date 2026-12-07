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

export interface OperatorSnapshot {
  signIn: "browser" | "bearer";
  session: BffSessionInfo | null;
  passkeys: WebAuthnCredentialInfo[];
  health: Awaited<ReturnType<typeof api.getDeploymentHealth>>;
  keys: TrustedKeyInfo[];
  operatorState: OperatorStateResponse;
}

export type OperatorLoadPhase =
  | { kind: "loading" }
  | { kind: "unauthenticated"; authMethods: BffAuthMethods | null; statusSentence: string }
  | { kind: "ready"; data: OperatorSnapshot }
  | { kind: "error"; message: string; staleData?: OperatorSnapshot };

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

function isAuthError(err: unknown): boolean {
  if (err instanceof ConnectApiError) {
    return (
      err.code === "http_401" ||
      err.code === "http_403" ||
      err.code === "unauthenticated" ||
      err.code === "permission_denied"
    );
  }
  if (err instanceof Error) {
    const lower = err.message.toLowerCase();
    return lower.includes("401") || lower.includes("unauthorized") || lower.includes("unauthenticated");
  }
  return false;
}

function buildStatusSentence(methods: BffAuthMethods | null): string {
  if (methods?.bootstrap_available) {
    return "Server started. Register the first operator passkey to administer this deployment.";
  }
  return "Operator plane is running. Sign in to administer this deployment.";
}

async function loadProtectedData(): Promise<{
  health: Awaited<ReturnType<typeof api.getDeploymentHealth>>;
  keys: TrustedKeyInfo[];
  operatorState: OperatorStateResponse;
}> {
  const [health, keys, operatorState] = await Promise.all([
    api.getDeploymentHealth(),
    api.listDeploymentKeys(),
    api.getOperatorState(),
  ]);
  return { health, keys, operatorState };
}

export function useOperatorSnapshotQueries(): {
  phase: OperatorLoadPhase;
  invalidateAll: () => Promise<void>;
} {
  const queryClient = useQueryClient();
  const lastReadyRef = useRef<OperatorSnapshot | undefined>(undefined);

  const query = useQuery<OperatorLoadPhase>({
    queryKey: operatorQueryKeys.all,
    queryFn: async ({ signal }): Promise<OperatorLoadPhase> => {
      const bearer = getApiToken();
      if (bearer) {
        try {
          const { health, keys, operatorState } = await loadProtectedData();
          const data: OperatorSnapshot = {
            signIn: "bearer",
            session: null,
            passkeys: [],
            health,
            keys,
            operatorState,
          };
          lastReadyRef.current = data;
          return { kind: "ready", data };
        } catch (err) {
          if (isAuthError(err)) {
            const authMethods = await fetchBffAuthMethods(signal);
            return {
              kind: "unauthenticated",
              authMethods,
              statusSentence: "Dedicated operator token was rejected. Sign in or provide a valid token.",
            };
          }
          return {
            kind: "error",
            message: err instanceof Error ? err.message : "Failed to load operator state",
            staleData: lastReadyRef.current,
          };
        }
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
        try {
          const [protectedData, passkeys] = await Promise.all([
            loadProtectedData(),
            listPasskeys().catch(() => [] as WebAuthnCredentialInfo[]),
          ]);
          const data: OperatorSnapshot = {
            signIn: "browser",
            session: probe.session,
            passkeys,
            ...protectedData,
          };
          lastReadyRef.current = data;
          return { kind: "ready", data };
        } catch (err) {
          if (isAuthError(err)) {
            const authMethods = await fetchBffAuthMethods(signal);
            return {
              kind: "unauthenticated",
              authMethods,
              statusSentence: buildStatusSentence(authMethods),
            };
          }
          return {
            kind: "error",
            message: err instanceof Error ? err.message : "Failed to load operator state",
            staleData: lastReadyRef.current,
          };
        }
      }

      try {
        const protectedData = await loadProtectedData();
        const data: OperatorSnapshot = {
          signIn: "bearer",
          session: null,
          passkeys: [],
          ...protectedData,
        };
        lastReadyRef.current = data;
        return { kind: "ready", data };
      } catch (err) {
        if (isAuthError(err)) {
          return {
            kind: "unauthenticated",
            authMethods: null,
            statusSentence: "Operator plane requires a dedicated operator token.",
          };
        }
        return {
          kind: "error",
          message: err instanceof Error ? err.message : "Failed to load operator state",
          staleData: lastReadyRef.current,
        };
      }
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
