import React from "react";

interface GatewayStatusCardProps {
  testId: string;
  title: string;
  body: string;
  /** `h1` when the card is the page, `h2` under a space's own heading. */
  headingLevel?: "h1" | "h2";
  children?: React.ReactNode;
}

/** One centred message, used for every state in which no space is shown. */
export function GatewayStatusCard({
  testId,
  title,
  body,
  headingLevel: Heading = "h1",
  children,
}: GatewayStatusCardProps) {
  return (
    <section
      data-testid={testId}
      className="mx-auto flex max-w-lg flex-col items-center gap-4 px-6 py-16 text-center"
    >
      <Heading className="text-xl font-semibold text-contrast">{title}</Heading>
      <p className="text-sm text-muted">{body}</p>
      {children}
    </section>
  );
}
