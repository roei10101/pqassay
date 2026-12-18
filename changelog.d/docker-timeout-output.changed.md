When a docker command times out (a stalled image build, for example), the
error now ends with the last 40 lines the command wrote, so it shows the
step that stalled. It used to say only that the command timed out.
