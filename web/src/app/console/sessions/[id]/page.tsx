import type { Metadata } from "next";
import { Console } from "@/components/console/Console";
export const metadata: Metadata = { title: "Session" };
/** A link to one session: the console, filtered to it. */
export default async function SessionPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <Console initialSession={decodeURIComponent(id)} />;
}
