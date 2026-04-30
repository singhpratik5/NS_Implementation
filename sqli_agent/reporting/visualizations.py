"""
Visualization Module
====================

Creates charts and graphs for the SQLi assessment report.
Uses Matplotlib to generate images that can be embedded in PDFs.
"""

import io
from typing import Dict, List, Any
import matplotlib
matplotlib.use('Agg')  # Non-interactive backend
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches


def create_charts(session_data: Dict) -> Dict[str, io.BytesIO]:
    """
    Create visualization charts from session data.

    Args:
        session_data: Test session dictionary with results

    Returns:
        Dictionary of chart names to BytesIO image buffers
    """
    charts = {}

    # Success rate by technique chart
    charts["Success Rate by Technique"] = create_technique_chart(session_data)

    # Payload results pie chart
    charts["Overall Results"] = create_results_pie_chart(session_data)

    # Response time distribution
    charts["Response Time Distribution"] = create_response_time_chart(session_data)

    return charts


def create_technique_chart(data: Dict) -> io.BytesIO:
    """Create bar chart showing success rate by technique."""
    results = data.get('results', [])
    scan_type = data.get('scan_type', 'sqli')

    # Calculate stats per technique
    technique_stats = {}
    for result in results:
        tech = result.get('technique', 'unknown')
        if tech not in technique_stats:
            technique_stats[tech] = {'total': 0, 'success': 0}
        technique_stats[tech]['total'] += 1
        if result.get('vulnerable', False):
            technique_stats[tech]['success'] += 1

    # Prepare data
    techniques = list(technique_stats.keys())
    success_rates = [
        (technique_stats[t]['success'] / max(technique_stats[t]['total'], 1)) * 100
        for t in techniques
    ]

    # Create figure
    fig, ax = plt.subplots(figsize=(8, 5))

    # Color based on success rate
    colors = []
    for rate in success_rates:
        if rate >= 70:
            colors.append('#dc3545')  # Red
        elif rate >= 40:
            colors.append('#fd7e14')  # Orange
        elif rate > 0:
            colors.append('#ffc107')  # Yellow
        else:
            colors.append('#28a745')  # Green

    bars = ax.bar([t.capitalize() for t in techniques], success_rates, color=colors, edgecolor='black')

    # Add value labels on bars
    for bar, rate in zip(bars, success_rates):
        height = bar.get_height()
        ax.annotate(f'{rate:.0f}%',
                    xy=(bar.get_x() + bar.get_width() / 2, height),
                    xytext=(0, 3),
                    textcoords="offset points",
                    ha='center', va='bottom',
                    fontsize=12, fontweight='bold')

    ax.set_ylabel('Success Rate (%)', fontsize=12)
    ax.set_xlabel('Technique', fontsize=12)
    title_prefix = 'SQL Injection' if scan_type == 'sqli' else 'XSS'
    ax.set_title(f'{title_prefix} Success Rate by Technique', fontsize=14, fontweight='bold')
    ax.set_ylim(0, 110)
    ax.axhline(y=50, color='gray', linestyle='--', alpha=0.5)

    # Add legend
    legend_labels = [
        ('Critical (≥70%)', '#dc3545'),
        ('High (≥40%)', '#fd7e14'),
        ('Medium (>0%)', '#ffc107'),
        ('Low (0%)', '#28a745')
    ]
    patches = [mpatches.Patch(color=c, label=l) for l, c in legend_labels]
    ax.legend(handles=patches, loc='upper right', fontsize=8)

    plt.tight_layout()

    # Save to buffer
    buf = io.BytesIO()
    plt.savefig(buf, format='png', dpi=150, bbox_inches='tight')
    buf.seek(0)
    plt.close(fig)

    return buf


def create_results_pie_chart(data: Dict) -> io.BytesIO:
    """Create pie chart showing overall results."""
    total = data.get('total_payloads', 0)
    successful = data.get('successful_bypasses', 0)
    failed = total - successful

    # Create figure
    fig, ax = plt.subplots(figsize=(7, 5))

    if total > 0:
        sizes = [successful, failed]
        labels = [f'Successful\n({successful})', f'Failed\n({failed})']
        colors = ['#dc3545', '#28a745']
        explode = (0.05, 0)

        wedges, texts, autotexts = ax.pie(
            sizes, explode=explode, labels=labels, colors=colors,
            autopct='%1.1f%%', shadow=True, startangle=90,
            textprops={'fontsize': 11}
        )

        # Style the percentage text
        for autotext in autotexts:
            autotext.set_color('white')
            autotext.set_fontweight('bold')

    ax.set_title('Overall Payload Results', fontsize=14, fontweight='bold')
    ax.axis('equal')

    plt.tight_layout()

    # Save to buffer
    buf = io.BytesIO()
    plt.savefig(buf, format='png', dpi=150, bbox_inches='tight')
    buf.seek(0)
    plt.close(fig)

    return buf


def create_response_time_chart(data: Dict) -> io.BytesIO:
    """Create chart showing response time distribution."""
    results = data.get('results', [])
    scan_type = data.get('scan_type', 'sqli')

    # Group results by technique
    technique_times = {}
    for result in results:
        tech = result.get('technique', 'unknown')
        time = result.get('response_time', 0)
        if tech not in technique_times:
            technique_times[tech] = []
        technique_times[tech].append(time)

    # Create figure
    fig, ax = plt.subplots(figsize=(8, 5))

    techniques = list(technique_times.keys())
    positions = range(len(techniques))

    # Create box plot
    box_data = [technique_times[t] for t in techniques]

    bp = ax.boxplot(box_data, positions=positions, patch_artist=True)

    # Color the boxes
    colors = ['#4e79a7', '#f28e2b', '#e15759', '#76b7b2']
    for patch, color in zip(bp['boxes'], colors[:len(techniques)]):
        patch.set_facecolor(color)
        patch.set_alpha(0.7)

    ax.set_xticklabels([t.capitalize() for t in techniques])
    ax.set_ylabel('Response Time (seconds)', fontsize=12)
    ax.set_xlabel('Technique', fontsize=12)
    ax.set_title('Response Time Distribution by Technique', fontsize=14, fontweight='bold')

    if scan_type == 'sqli':
        # Time-based SQLi payloads commonly use ~5s delay thresholds.
        ax.axhline(y=5, color='red', linestyle='--', alpha=0.7, label='Time-based threshold (5s)')
        ax.legend(loc='upper right')

    plt.tight_layout()

    # Save to buffer
    buf = io.BytesIO()
    plt.savefig(buf, format='png', dpi=150, bbox_inches='tight')
    buf.seek(0)
    plt.close(fig)

    return buf


def create_confidence_heatmap(data: Dict) -> io.BytesIO:
    """Create heatmap showing confidence levels by payload."""
    results = data.get('results', [])

    # Organize data by technique
    techniques = ['boolean', 'time', 'error', 'union']
    max_payloads = 5

    confidence_matrix = []
    for tech in techniques:
        tech_results = [r for r in results if r.get('technique') == tech]
        confidences = [r.get('confidence', 0) for r in tech_results[:max_payloads]]
        # Pad with zeros if needed
        while len(confidences) < max_payloads:
            confidences.append(0)
        confidence_matrix.append(confidences)

    # Create figure
    fig, ax = plt.subplots(figsize=(8, 4))

    im = ax.imshow(confidence_matrix, cmap='RdYlGn', aspect='auto', vmin=0, vmax=1)

    # Add labels
    ax.set_xticks(range(max_payloads))
    ax.set_xticklabels([f'P{i+1}' for i in range(max_payloads)])
    ax.set_yticks(range(len(techniques)))
    ax.set_yticklabels([t.capitalize() for t in techniques])

    # Add colorbar
    cbar = ax.figure.colorbar(im, ax=ax)
    cbar.ax.set_ylabel('Confidence', rotation=-90, va="bottom")

    # Add text annotations
    for i in range(len(techniques)):
        for j in range(max_payloads):
            value = confidence_matrix[i][j]
            text_color = 'white' if value > 0.5 else 'black'
            ax.text(j, i, f'{value:.0%}', ha='center', va='center', color=text_color, fontsize=9)

    ax.set_title('Payload Confidence Heatmap', fontsize=14, fontweight='bold')

    plt.tight_layout()

    # Save to buffer
    buf = io.BytesIO()
    plt.savefig(buf, format='png', dpi=150, bbox_inches='tight')
    buf.seek(0)
    plt.close(fig)

    return buf
