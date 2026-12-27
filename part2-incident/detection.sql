SELECT eventTime, eventSource, eventName, sourceIPAddress,
       userAgent, errorCode, requestParameters
FROM <cloudtrail_event_data_store>
WHERE eventTime >= '2026-07-04T00:00:00Z'
  AND (
    (userIdentity.userName = 'svc-report-export'
      AND sourceIPAddress <> '192.0.2.200')
    OR (eventSource = 'iam.amazonaws.com'
      AND userIdentity.userName = 'svc-report-export'
      AND eventName IN ('CreateAccessKey','UpdateAccessKey','DeleteAccessKey'))
    OR (eventSource = 's3.amazonaws.com'
      AND eventName = 'GetObject'
      AND requestParameters.bucketName = 'learnapp-user-exports')
  )
ORDER BY eventTime DESC;
