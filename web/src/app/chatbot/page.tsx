import type { Metadata } from "next";
import { Footer } from "@/components/sections/Footer";
import { ButtonLink } from "@/components/ui/Button";
import { ChatStory } from "@/components/chatbot/ChatStory";
import { ChatFeatures } from "@/components/chatbot/ChatFeatures";
import { ROUTES } from "@/lib/constants/routes";

export const metadata: Metadata = {
  title: "Chat guide",
  description: "What the console chat can do and which DIDA layer checks each part: messages, your own documents, tools and autonomous runs.",
};

export default function ChatbotPage() {
  return (
    <>
      <main id="main" tabIndex={-1}>
        <header className="container-x pb-14 pt-16 md:pb-16 md:pt-24">
          <h1 className="display max-w-[20ch]">A real model, with a layer on every path.</h1>
          <p className="lead mt-6 max-w-[54ch]">
            The console chat talks to a hosted model through DIDA. It answers questions, reads the files you attach, calls
            tools and can run a task on its own. Scroll to see which layer checks each of these paths.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <ButtonLink href={`${ROUTES.console}#chat`} arrow>Open the chat</ButtonLink>
            <ButtonLink href={ROUTES.architecture} variant="secondary">How each layer decides</ButtonLink>
          </div>
        </header>

        <div className="container-x"><ChatStory /></div>

        <div className="container-x section"><ChatFeatures /></div>
      </main>
      <Footer />
    </>
  );
}
