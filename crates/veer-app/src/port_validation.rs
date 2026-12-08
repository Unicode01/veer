//! Port of internal/app/port_validation.go.

use crate::model::PortRange;

pub fn valid_forward_ports(in_port: i64, out_port: i64) -> bool {
    (1..=65535).contains(&in_port) && (1..=65535).contains(&out_port)
}

/// Go `validatePortRangePorts`: "" when the range is valid, otherwise the
/// message the API returns.
pub fn validate_port_range_ports(pr: &PortRange) -> &'static str {
    if !valid_forward_ports(pr.start_port, pr.out_start_port) || pr.end_port < 1 || pr.end_port > 65535 {
        return "ports must be between 1 and 65535";
    }
    if pr.start_port > pr.end_port {
        return "start_port must be <= end_port";
    }
    // Subtract only after validating every operand, including persisted/IPC values.
    if pr.end_port - pr.start_port > 65535 - pr.out_start_port {
        return "outbound port range must end at or below 65535";
    }
    ""
}
