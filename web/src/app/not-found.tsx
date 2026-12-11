import { ButtonLink } from "@/components/ui/Button";
import { PlanDrawing } from "@/components/drawing/PlanDrawing";
import { Footer } from "@/components/sections/Footer";
import { ROUTES } from "@/lib/constants/routes";

export default function NotFound() {
  return (
    <>
      <main id="main" tabIndex={-1} className="container-x grid min-h-[78svh] items-center gap-12 py-24 md:grid-cols-12">
        <div className="md:col-span-6">
          <h1 className="h2 max-w-[16ch]">No opening leads to this page.</h1>
          <p className="lead mt-5 max-w-[40ch]">The address does not exist on this site. Every page is reachable from the top bar.</p>
          <div className="mt-8 flex flex-wrap gap-3">
            <ButtonLink href={ROUTES.home}>Back to the home page</ButtonLink>
            <ButtonLink href={ROUTES.console} variant="secondary">Open the console</ButtonLink>
          </div>
        </div>
        <div className="md:col-span-5 md:col-start-8">
          <PlanDrawing labels={false} title="Plan of the DIDA mark" className="mx-auto max-w-[20rem]" />
        </div>
      </main>
      <Footer />
    </>
  );
}
