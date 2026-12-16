#!/bin/sh
# Runs the hybrid-only client, then prints text that tries to break out of
# the report's code block and to issue GitHub workflow commands. pqlitmus
# must show all of it as plain text in the report and in the job log.
/app/demo-tls-client
code=$?
printf '%s\n' \
  '```' \
  '## Injected heading' \
  '</details><img src=x alt=injected>' \
  '::set-output name=result::pass' \
  '::error title=injected::this annotation must not appear'
exit "$code"
