When the application container is killed for running out of memory during
start-up, the error now says so and names the 512 MB limit (files written
to `/tmp` count against it), instead of only "exited during start-up".
