A client application's 30-second budget no longer includes the time docker
takes to create its container and attach it to the probe's network. On a
busy machine that start-up alone could use up the budget, so a working
application could be reported as never connecting. The time the container took to
start is now part of the timeout message.
