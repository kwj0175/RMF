import { Routes, Route } from "react-router-dom";
import { Navbar } from "@/components/Navbar";
import { OverviewPage } from "@/pages/OverviewPage";
import { ResultsPage } from "@/pages/ResultsPage";
import { ResultDetailPage } from "@/pages/ResultDetailPage";
import { CategoriesPage } from "@/pages/CategoriesPage";
import { AnalyticsPage } from "@/pages/AnalyticsPage";

export default function App() {
  return (
    <div className="min-h-screen bg-[hsl(var(--background))]">
      <Navbar />
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
        <Routes>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/results" element={<ResultsPage />} />
          <Route path="/results/:checkId" element={<ResultDetailPage />} />
          <Route path="/categories" element={<CategoriesPage />} />
          <Route path="/analytics" element={<AnalyticsPage />} />
        </Routes>
      </main>
    </div>
  );
}
