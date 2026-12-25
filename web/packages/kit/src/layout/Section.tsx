// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useId, type ReactNode } from "react";
import { Heading, VStack } from "@grdr/ui";
import type { OneTo } from "./bounded";

export interface SectionSpec {
  id: string;
  title: string;
  children: ReactNode;
}

/** A page holds at most three sections. A fourth fails `tsc`. */
export type Sections = OneTo<SectionSpec, 3>;

function PageSection({ title, children }: SectionSpec) {
  const headingId = useId();
  return (
    <VStack gap={3} role="region" aria-labelledby={headingId}>
      <Heading level={2} id={headingId}>
        {title}
      </Heading>
      {children}
    </VStack>
  );
}

export function PageSections({ sections }: { sections: Sections }) {
  return (
    <VStack gap={5}>
      {sections.map((section) => (
        <PageSection key={section.id} {...section} />
      ))}
    </VStack>
  );
}
