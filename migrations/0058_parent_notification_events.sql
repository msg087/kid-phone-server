-- Keep routine events in History. Native reconnects and browser push must agree
-- about which events still need a parent's attention.
CREATE VIEW parent_notification_events AS
SELECT id FROM parent_events
WHERE read_at IS NULL AND actionable_state != 'resolved'
  AND (event_type IN ('app_request_created', 'policy_apply_failed', 'parent_pin_failed',
                      'offline_override_used', 'unauthorized_package_observed', 'management_state_changed')
       OR (event_type = 'app_request_decided' AND actionable_state = 'action_required'));
