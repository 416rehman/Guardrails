// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactNode } from "react";
import { Button, GrdrIcon, Heading, HStack, Text, VStack, type GrdrIconName } from "@grdr/ui";

/** The one thing a page is for: a page has exactly one, so the header takes exactly one. */
export interface PrimaryAction {
  label: string;
  icon?: GrdrIconName;
  onAction: () => void;
  isDisabled?: boolean;
}

export interface PageHeaderProps {
  title: string;
  purpose?: string;
  primaryAction?: PrimaryAction;
  moreMenu?: ReactNode;
}

export function PageHeader({ title, purpose, primaryAction, moreMenu }: PageHeaderProps) {
  return (
    <HStack gap={3} align="center" justify="between" wrap="wrap">
      <VStack gap={1}>
        <Heading level={1} tabIndex={-1}>
          {title}
        </Heading>
        {purpose ? (
          <Text type="supporting" color="secondary">
            {purpose}
          </Text>
        ) : null}
      </VStack>
      <HStack gap={2} align="center">
        {moreMenu}
        {primaryAction ? (
          <Button
            variant="primary"
            label={primaryAction.label}
            icon={primaryAction.icon ? <GrdrIcon name={primaryAction.icon} size={14} /> : undefined}
            isDisabled={primaryAction.isDisabled}
            onClick={primaryAction.onAction}
          />
        ) : null}
      </HStack>
    </HStack>
  );
}
