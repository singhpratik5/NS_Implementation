"""
PDF Report Generator
====================

Generates professional PDF penetration test reports using ReportLab.
Includes executive summary, findings, statistics, and visualizations.
"""

from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional
import io
from html import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch, cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Image, ListFlowable, ListItem
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY

from sqli_agent.config import settings


class PDFReportGenerator:
    """Generates PDF penetration test reports."""

    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()

    def _setup_custom_styles(self):
        """Setup custom paragraph styles."""
        # Title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            alignment=TA_CENTER,
            textColor=colors.HexColor('#1a1a2e')
        ))

        # Subtitle
        self.styles.add(ParagraphStyle(
            name='Subtitle',
            parent=self.styles['Normal'],
            fontSize=12,
            spaceAfter=20,
            alignment=TA_CENTER,
            textColor=colors.HexColor('#4a4a4a')
        ))

        # Section header
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading2'],
            fontSize=16,
            spaceBefore=20,
            spaceAfter=10,
            textColor=colors.HexColor('#16213e')
        ))

        # Body text (renamed to avoid conflict with default BodyText)
        self.styles.add(ParagraphStyle(
            name='CustomBody',
            parent=self.styles['Normal'],
            fontSize=10,
            spaceAfter=8,
            alignment=TA_JUSTIFY,
            leading=14
        ))

        # Finding title
        self.styles.add(ParagraphStyle(
            name='FindingTitle',
            parent=self.styles['Normal'],
            fontSize=11,
            fontName='Helvetica-Bold',
            spaceBefore=10,
            spaceAfter=5,
            textColor=colors.HexColor('#e94560')
        ))

        # Code/payload style (renamed to avoid conflict)
        self.styles.add(ParagraphStyle(
            name='CodeBlock',
            parent=self.styles['Normal'],
            fontSize=9,
            fontName='Courier',
            backColor=colors.HexColor('#f5f5f5'),
            leftIndent=10,
            rightIndent=10,
            spaceBefore=5,
            spaceAfter=5
        ))

    @staticmethod
    def _safe_text(value: Any) -> str:
        """Escape dynamic text so ReportLab doesn't parse it as XML/HTML markup."""
        return escape(str(value), quote=False)

    def generate(
        self,
        session_data: Dict,
        output_path: Optional[str] = None,
        include_charts: bool = True
    ) -> str:
        """
        Generate PDF report from test session data.

        Args:
            session_data: Test session dictionary with results
            output_path: Output file path (auto-generated if None)
            include_charts: Whether to include visualization charts

        Returns:
            Path to generated PDF file
        """
        if output_path is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            scan_type = session_data.get("scan_type", "sqli")
            output_path = settings.reports_dir / f"{scan_type}_report_{timestamp}.pdf"

        # Create document
        doc = SimpleDocTemplate(
            str(output_path),
            pagesize=A4,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=72
        )

        # Build content
        story = []

        # Title page
        story.extend(self._create_title_page(session_data))
        story.append(PageBreak())

        # Executive summary
        story.extend(self._create_executive_summary(session_data))

        # Methodology
        story.extend(self._create_methodology_section_for_scan(session_data.get("scan_type", "sqli")))

        # Statistics
        story.extend(self._create_statistics_section(session_data))

        # Charts
        if include_charts:
            story.extend(self._create_charts_section(session_data))

        # Detailed findings
        story.append(PageBreak())
        story.extend(self._create_findings_section(session_data))

        # Recommendations
        story.extend(self._create_recommendations_section(session_data))

        # Build PDF
        doc.build(story)

        return str(output_path)

    def _create_title_page(self, data: Dict) -> List:
        """Create title page content."""
        elements = []
        scan_type = data.get("scan_type", "sqli")
        title = "SQL Injection" if scan_type == "sqli" else "Cross-Site Scripting (XSS)"

        elements.append(Spacer(1, 2 * inch))

        # Title
        elements.append(Paragraph(
            f"{title} Vulnerability<br/>Assessment Report",
            self.styles['CustomTitle']
        ))

        elements.append(Spacer(1, 0.5 * inch))

        # Target info
        elements.append(Paragraph(
            f"Target: {self._safe_text(data.get('target_url', 'N/A'))}",
            self.styles['Subtitle']
        ))

        elements.append(Paragraph(
            f"Assessment Date: {data.get('start_time', 'N/A')[:10]}",
            self.styles['Subtitle']
        ))

        elements.append(Spacer(1, 1 * inch))

        # Summary box
        success_rate = data.get('success_rate', '0%')
        risk_color = self._get_risk_color(float(success_rate.replace('%', '')))

        summary_data = [
            ['Assessment Summary', ''],
            ['Total Payloads Tested', str(data.get('total_payloads', 0))],
            ['Successful Bypasses', str(data.get('successful_bypasses', 0))],
            ['Success Rate', success_rate],
            ['LLM Provider', data.get('llm_provider', 'N/A')],
        ]

        summary_table = Table(summary_data, colWidths=[3 * inch, 2 * inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#16213e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f8f9fa')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#dee2e6')),
            ('FONTSIZE', (0, 1), (-1, -1), 10),
            ('PADDING', (0, 0), (-1, -1), 8),
        ]))

        elements.append(summary_table)

        elements.append(Spacer(1, 1 * inch))

        # Footer note
        elements.append(Paragraph(
            "Generated by Agentic AI for OWASP Vulnerability Detection",
            self.styles['Subtitle']
        ))

        return elements

    def _create_executive_summary(self, data: Dict) -> List:
        """Create executive summary section."""
        elements = []
        scan_type = data.get("scan_type", "sqli")
        vuln_name = "SQL injection" if scan_type == "sqli" else "XSS"

        elements.append(Paragraph("Executive Summary", self.styles['SectionHeader']))

        success_rate = float(data.get('success_rate', '0%').replace('%', ''))

        impact_text = (
            "to session hijacking, malicious script execution, and credential theft"
            if scan_type == "xss"
            else "to database manipulation attacks"
        )

        if success_rate >= 70:
            risk = "CRITICAL"
            summary = f"""The assessment revealed <b>critical {vuln_name} vulnerabilities</b> in the target
            application. With a {success_rate:.0f}% payload success rate, the application is highly susceptible
            {impact_text}. Immediate remediation is strongly recommended."""
        elif success_rate >= 40:
            risk = "HIGH"
            summary = f"""The assessment identified <b>significant {vuln_name} vulnerabilities</b>.
            A {success_rate:.0f}% success rate indicates exploitable weaknesses that could lead to
            unauthorized data access. Remediation should be prioritized."""
        elif success_rate > 0:
            risk = "MEDIUM"
            summary = f"""The assessment found <b>some {vuln_name} vulnerabilities</b> with a
            {success_rate:.0f}% success rate. While not immediately critical, these issues should
            be addressed to improve application security."""
        else:
            risk = "LOW"
            summary = f"""The assessment found <b>no exploitable {vuln_name} vulnerabilities</b>
            with the tested payloads. The application demonstrates adequate input validation
            for the tested parameters."""

        elements.append(Paragraph(summary, self.styles['CustomBody']))

        elements.append(Spacer(1, 0.2 * inch))

        # Risk level indicator
        risk_color = self._get_risk_color(success_rate)
        risk_table = Table(
            [['Risk Level', risk]],
            colWidths=[2 * inch, 2 * inch]
        )
        risk_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, 0), colors.HexColor('#f8f9fa')),
            ('BACKGROUND', (1, 0), (1, 0), risk_color),
            ('TEXTCOLOR', (1, 0), (1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 12),
            ('PADDING', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#dee2e6')),
        ]))

        elements.append(risk_table)

        return elements

    def _create_methodology_section_for_scan(self, scan_type: str) -> List:
        """Create methodology section for a specific scan type."""
        elements = []

        elements.append(Paragraph("Methodology", self.styles['SectionHeader']))

        methodology_text = """The assessment was conducted using an LLM-powered multi-agent framework
        based on the ReAct (Reasoning and Acting) paradigm. The agent systematically tested the target
        application using four payload techniques:"""

        elements.append(Paragraph(methodology_text, self.styles['CustomBody']))

        if scan_type == "xss":
            techniques = [
                "<b>Reflected:</b> Tests direct payload reflection in HTML output",
                "<b>Attribute:</b> Probes attribute context break-outs and URI sinks",
                "<b>Event:</b> Tests inline JavaScript event-handler injection",
                "<b>Script-context:</b> Attempts JavaScript string or script-tag break-out"
            ]
        else:
            techniques = [
                "<b>Boolean-based:</b> Manipulates WHERE clause logic to bypass authentication",
                "<b>Time-based:</b> Uses database SLEEP functions to confirm blind injection",
                "<b>Error-based:</b> Forces database errors to extract information",
                "<b>Union-based:</b> Appends SELECT queries to extract data directly"
            ]

        for technique in techniques:
            elements.append(Paragraph(f"• {technique}", self.styles['CustomBody']))

        return elements

    def _create_statistics_section(self, data: Dict) -> List:
        """Create statistics section."""
        elements = []

        elements.append(Paragraph("Test Statistics", self.styles['SectionHeader']))

        # Calculate technique breakdown
        results = data.get('results', [])
        technique_stats = {}

        for result in results:
            tech = result.get('technique', 'unknown')
            if tech not in technique_stats:
                technique_stats[tech] = {'total': 0, 'success': 0}
            technique_stats[tech]['total'] += 1
            if result.get('vulnerable', False):
                technique_stats[tech]['success'] += 1

        # Create statistics table
        stats_data = [['Technique', 'Tested', 'Successful', 'Success Rate']]

        for tech, stats in technique_stats.items():
            rate = (stats['success'] / max(stats['total'], 1)) * 100
            stats_data.append([
                tech.capitalize(),
                str(stats['total']),
                str(stats['success']),
                f"{rate:.0f}%"
            ])

        # Add totals row
        total_tested = data.get('total_payloads', 0)
        total_success = data.get('successful_bypasses', 0)
        stats_data.append([
            'TOTAL',
            str(total_tested),
            str(total_success),
            data.get('success_rate', '0%')
        ])

        stats_table = Table(stats_data, colWidths=[1.5 * inch, 1 * inch, 1 * inch, 1.2 * inch])
        stats_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#16213e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, -1), (-1, -1), 'Helvetica-Bold'),
            ('BACKGROUND', (0, -1), (-1, -1), colors.HexColor('#e9ecef')),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#dee2e6')),
            ('PADDING', (0, 0), (-1, -1), 8),
        ]))

        elements.append(stats_table)

        # Extracted data section
        extracted = data.get('all_extracted_data', [])
        if extracted:
            elements.append(Spacer(1, 0.2 * inch))
            elements.append(Paragraph("Extracted Data:", self.styles['FindingTitle']))

            for item in extracted[:10]:  # Limit to 10 items
                elements.append(Paragraph(f"• {self._safe_text(item)}", self.styles['CustomBody']))

        return elements

    def _create_charts_section(self, data: Dict) -> List:
        """Create charts section with visualizations."""
        elements = []

        elements.append(Paragraph("Visualizations", self.styles['SectionHeader']))

        try:
            from sqli_agent.reporting.visualizations import create_charts
            chart_images = create_charts(data)

            for chart_name, img_buffer in chart_images.items():
                elements.append(Paragraph(chart_name, self.styles['CustomBody']))
                img = Image(img_buffer, width=5 * inch, height=3 * inch)
                elements.append(img)
                elements.append(Spacer(1, 0.2 * inch))

        except Exception as e:
            elements.append(Paragraph(
                f"Charts could not be generated: {self._safe_text(str(e))}",
                self.styles['CustomBody']
            ))

        return elements

    def _create_findings_section(self, data: Dict) -> List:
        """Create detailed findings section."""
        elements = []

        elements.append(Paragraph("Detailed Findings", self.styles['SectionHeader']))

        results = data.get('results', [])
        vulnerable_results = [r for r in results if r.get('vulnerable', False)]

        if not vulnerable_results:
            elements.append(Paragraph(
                "No vulnerabilities were detected during this assessment.",
                self.styles['CustomBody']
            ))
            return elements

        for i, result in enumerate(vulnerable_results[:15], 1):  # Limit to 15
            elements.append(Paragraph(
                f"Finding #{i}: {self._safe_text(result.get('payload_id', 'N/A'))}",
                self.styles['FindingTitle']
            ))

            details = f"""
            <b>Technique:</b> {result.get('technique', 'N/A').capitalize()}<br/>
            <b>Confidence:</b> {result.get('confidence', 0) * 100:.0f}%<br/>
            <b>Response Time:</b> {result.get('response_time', 0)}s
            """
            elements.append(Paragraph(details, self.styles['CustomBody']))

            elements.append(Paragraph("Payload:", self.styles['CustomBody']))
            elements.append(Paragraph(
                self._safe_text(result.get('payload', 'N/A')),
                self.styles['CodeBlock']
            ))

            indicators = result.get('indicators', [])
            if indicators:
                elements.append(Paragraph("Indicators:", self.styles['CustomBody']))
                for indicator in indicators:
                    elements.append(Paragraph(f"• {self._safe_text(indicator)}", self.styles['CustomBody']))

            elements.append(Spacer(1, 0.1 * inch))

        return elements

    def _create_recommendations_section(self, data: Dict) -> List:
        """Create recommendations section."""
        elements = []

        elements.append(Paragraph("Recommendations", self.styles['SectionHeader']))

        recommendations = [
            "<b>Input Validation:</b> Implement strict input validation using allowlists for all user inputs",
            "<b>Parameterized Queries:</b> Use prepared statements and parameterized queries for all database operations",
            "<b>Least Privilege:</b> Configure database accounts with minimum required permissions",
            "<b>Error Handling:</b> Implement custom error pages that don't reveal database information",
            "<b>WAF Deployment:</b> Consider deploying a Web Application Firewall with SQLi protection rules",
            "<b>Regular Testing:</b> Conduct periodic security assessments to identify new vulnerabilities"
        ]

        for rec in recommendations:
            elements.append(Paragraph(f"• {rec}", self.styles['CustomBody']))

        return elements

    def _get_risk_color(self, success_rate: float) -> colors.Color:
        """Get color based on risk level."""
        if success_rate >= 70:
            return colors.HexColor('#dc3545')  # Red - Critical
        elif success_rate >= 40:
            return colors.HexColor('#fd7e14')  # Orange - High
        elif success_rate > 0:
            return colors.HexColor('#ffc107')  # Yellow - Medium
        else:
            return colors.HexColor('#28a745')  # Green - Low
