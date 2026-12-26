import { FileDown } from 'lucide-react';
import { jsPDF } from 'jspdf';
import type { ScanRecord } from '../types';
import { RISK_BAND_ADVICE } from './ExplainablePanel';

export function PdfReportButton({ scan }: { scan: ScanRecord }) {
  const handleExport = () => {
    const doc = new jsPDF({ unit: 'pt', format: 'a4' });
    let y = 44;
    const left = 44;
    const maxWidth = 507;

    const addLine = (text: string, size = 10, color: [number, number, number] = [30, 35, 32], bold = false) => {
      if (y > 760) {
        doc.addPage();
        y = 44;
      }
      doc.setFont('helvetica', bold ? 'bold' : 'normal');
      doc.setFontSize(size);
      doc.setTextColor(...color);
      const lines = doc.splitTextToSize(text, maxWidth);
      doc.text(lines, left, y);
      y += lines.length * (size + 4) + 2;
    };

    // Header band (#080B14)
    doc.setFillColor(8, 11, 20);
    doc.rect(0, 0, 595, 74, 'F');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(18);
    doc.setTextColor(255, 255, 255);
    doc.text('PHISHGUARD SECURITY INTELLIGENCE REPORT', left, 38);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    doc.setTextColor(167, 180, 204);
    doc.text(`Scan ID: ${scan.id}   |   Generated: ${new Date().toISOString()}`, left, 56);

    const bandColors: Record<string, [number, number, number]> = {
      critical: [255, 23, 68],
      high: [255, 61, 113],
      medium: [255, 230, 0],
      suspicious: [255, 230, 0],
      low: [255, 184, 0],
      safe: [0, 255, 135],
    };
    const severityRgb = bandColors[scan.riskLevel] || [0, 255, 135];
    const advice = RISK_BAND_ADVICE[scan.riskLevel] || RISK_BAND_ADVICE.safe;

    y = 98;
    addLine('1. Executive Summary', 13, [17, 24, 39], true);
    addLine(`Submitted URL: ${scan.normalizedUrl}`, 10);
    addLine(`Submitted Domain: ${scan.submittedDomain} (Root: ${scan.rootDomain})`, 10);
    doc.setFillColor(...severityRgb);
    doc.rect(left, y - 9, 8, 10, 'F');
    doc.setTextColor(17, 24, 39);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.text(`Heuristic Risk Score: ${scan.riskScore}/100 (${scan.riskLevel.toUpperCase()})`, left + 14, y);
    y += 16;
    addLine(`Advice: ${advice}`, 9.5, [17, 24, 39], true);
    addLine(`Disclaimer: ${scan.indicators.heuristicDisclaimer}`, 9, [90, 96, 92]);

    y += 8;
    addLine('2. DNS & Infrastructure Observations', 13, [17, 24, 39], true);
    addLine(`A Records (IPv4): ${scan.dns.aRecords.join(', ') || 'None'}`, 10);
    addLine(`AAAA Records (IPv6): ${scan.dns.aaaaRecords.join(', ') || 'None'}`, 10);
    addLine(`NS Records: ${scan.dns.nsRecords.join(', ') || 'None'}`, 10);
    addLine(`MX Records: ${scan.dns.mxRecords.join(', ') || 'None'}`, 10);

    y += 6;
    addLine('3. IP Intelligence', 13, [17, 24, 39], true);
    if (scan.ipIntel.length > 0) {
      for (const ip of scan.ipIntel) {
        addLine(
          `${ip.ip} (${ip.version}) — ASN: ${ip.asn || 'N/A'} | Hosting: ${ip.hostingProvider || 'N/A'} | Location: ${ip.city || ''}, ${ip.country || 'N/A'}`,
          9.5
        );
      }
    } else {
      addLine('Not checked (no public IP resolved or network lookup skipped by SSRF policy).', 9.5, [90, 96, 92]);
    }

    // Order indicators to match ExplainablePanel on screen: triggered -> not checked -> clear
    const triggered = scan.indicators.indicators.filter((i) => i.status === 'triggered');
    const notChecked = scan.indicators.indicators.filter((i) => i.status === 'not checked' || i.status === 'unavailable');
    const clear = scan.indicators.indicators.filter((i) => i.status === 'clear');
    const orderedIndicators = [...triggered, ...notChecked, ...clear];

    y += 6;
    addLine('4. Explainable Phishing Indicators', 13, [17, 24, 39], true);
    for (const ind of orderedIndicators) {
      addLine(
        `[${ind.status.toUpperCase()}] ${ind.name} (+${ind.riskContribution}/${ind.maxContribution} pts, confidence: ${ind.confidence})`,
        9.5,
        [30, 35, 32],
        true
      );
      addLine(`   ${ind.explanation}`, 9, [80, 86, 82]);
    }

    y += 6;
    addLine('5. Threat Intelligence Feeds', 13, [17, 24, 39], true);
    for (const p of scan.threatIntel.providers) {
      addLine(`${p.provider}: ${p.summary}`, 9.5);
    }

    doc.save(`phishguard-report-${scan.submittedDomain.replace(/[^a-z0-9.-]/gi, '_')}.pdf`);
  };

  return (
    <button className="btn" onClick={handleExport} type="button">
      <FileDown size={15} />
      Export PDF Report
    </button>
  );
}
