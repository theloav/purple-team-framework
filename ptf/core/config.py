from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Caldera
    caldera_url: str = "http://localhost:8888"
    caldera_api_key: str = "ADMIN123"
    caldera_agent_group: str = "red"
    caldera_operation_timeout_seconds: int = 300
    caldera_poll_interval_seconds: int = 10

    # Elastic
    elastic_url: str = "http://localhost:9200"
    elastic_username: str = "elastic"
    elastic_password: str = "changeme"
    elastic_kibana_url: str = "http://localhost:5601"
    elastic_alerts_index: str = ".alerts-security.alerts-default"
    elastic_alert_window_minutes: int = 30

    # Coverage
    coverage_output_dir: str = "./reports"
    history_file: str = "./reports/history.json"

    model_config = SettingsConfigDict(env_file=".env", env_prefix="PTF_", extra="ignore")
