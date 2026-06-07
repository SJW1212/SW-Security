from __future__ import annotations

from pathlib import Path

from .analyzer_config import AnalyzerConfig
from .case_grouper import CaseGrouper
from .event_normalizer import EventNormalizer
from .event_xml_parser import EventXmlParser
from .field_extractor import FieldExtractor
from .llm_explained_report_generator import LLMExplainedReportGenerator
from .llm_payload_builder import LLMPayloadBuilder
from .markdown_report_generator import MarkdownReportGenerator
from .powershell_event_collector import PowerShellEventCollector
from .result_writer import ResultWriter
from .risk_classifier import RiskClassifier
from .security_log_analyzer import SecurityLogAnalyzer
from .suricata_dns_normalizer import SuricataDnsNormalizer
from .suricata_eve_dns_collector import SuricataEveDnsCollector

def build_analyzer(config: AnalyzerConfig) -> SecurityLogAnalyzer:
    output_dir = Path(config.output)

    collector = PowerShellEventCollector(timeout_seconds=180)
    xml_parser = EventXmlParser()
    field_extractor = FieldExtractor()
    classifier = RiskClassifier()
    normalizer = EventNormalizer(xml_parser, field_extractor, classifier)
    grouper = CaseGrouper(config.min_risk_score, config.case_gap_minutes)
    payload_builder = LLMPayloadBuilder(config.llm_max_cases)
    report_generator = MarkdownReportGenerator()
    writer = ResultWriter(output_dir)
    suricata_collector = SuricataEveDnsCollector() if config.suricata_eve_json else None
    suricata_normalizer = SuricataDnsNormalizer() if config.suricata_eve_json else None
    llm_report_generator = LLMExplainedReportGenerator(config, writer) if config.enable_llm_report else None

    return SecurityLogAnalyzer(
        config=config,
        collector=collector,
        normalizer=normalizer,
        grouper=grouper,
        payload_builder=payload_builder,
        report_generator=report_generator,
        writer=writer,
        suricata_collector=suricata_collector,
        suricata_normalizer=suricata_normalizer,
        llm_report_generator=llm_report_generator,
    )
