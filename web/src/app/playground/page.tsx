import type { Metadata } from "next";
import { Playground } from "@/components/playground/Playground";
import { Footer } from "@/components/sections/Footer";

export const metadata: Metadata = { title: "Playground", description: "Run real requests through DIDA's endpoints." };

export default function PlaygroundPage() {
  return (
    <>
      <main id="main" tabIndex={-1}>
        <header className="container-x pb-10 pt-16 md:pt-24">
          <h1 className="display max-w-[14ch]">Playground</h1>
          <p className="lead mt-6 max-w-[60ch]">
            Send one input to one layer, or the same text to several and see where each would stop it. Every tool calls a
            real endpoint on your running backend; nothing is canned.
          </p>
        </header>
        <div className="container-x border-t border-line pb-28 pt-10"><Playground /></div>
      </main>
      <Footer />
    </>
  );
}
