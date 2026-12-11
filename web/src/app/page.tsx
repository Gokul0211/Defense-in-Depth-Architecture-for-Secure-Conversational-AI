import { Hero } from "@/components/home/Hero";
import { PlanSequence } from "@/components/home/PlanSequence";
import { SplitPanel } from "@/components/home/SplitPanel";
import { LayerSchedule } from "@/components/home/LayerSchedule";
import { Measured } from "@/components/home/Measured";
import { RunIt } from "@/components/home/RunIt";
import { Footer } from "@/components/sections/Footer";

export default function Home() {
  return (
    <>
      <main id="main" tabIndex={-1}>
        <Hero />
        <PlanSequence />
        <SplitPanel />
        <LayerSchedule />
        <Measured />
        <RunIt />
      </main>
      <Footer />
    </>
  );
}
