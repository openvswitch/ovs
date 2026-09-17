import fcntl
import os
import resource

from unittest import mock

import pytest

import ovs.poller


def test_poller_uses_poll_by_default():
    with mock.patch.object(ovs.poller, '_using_eventlet_green_select',
                           return_value=False), \
            mock.patch.object(ovs.poller, 'gevent_monkey', None):
        assert isinstance(ovs.poller.Poller().poll, ovs.poller._PollPoll)


def test_poller_uses_select_under_eventlet():
    with mock.patch.object(ovs.poller, '_using_eventlet_green_select',
                           return_value=True):
        assert isinstance(ovs.poller.Poller().poll, ovs.poller._SelectSelect)


def test_poller_uses_select_under_gevent():
    gevent_monkey = mock.Mock()
    gevent_monkey.is_object_patched.return_value = True
    with mock.patch.object(ovs.poller, '_using_eventlet_green_select',
                           return_value=False), \
            mock.patch.object(ovs.poller, 'gevent_monkey', gevent_monkey):
        assert isinstance(ovs.poller.Poller().poll, ovs.poller._SelectSelect)
    gevent_monkey.is_object_patched.assert_called_once_with('select',
                                                            'select')


@pytest.fixture
def poll_wfd():
    """A _PollPoll and the always writable, never readable end of a pipe."""
    rfd, wfd = os.pipe()
    yield ovs.poller._PollPoll(), wfd
    os.close(rfd)
    os.close(wfd)


def test_poll_accumulates_events(poll_wfd):
    poll, wfd = poll_wfd
    poll.register(wfd, ovs.poller.POLLOUT)
    poll.register(wfd, ovs.poller.POLLIN)
    assert poll.poll(0) == [(wfd, ovs.poller.POLLOUT)]


def test_poll_clamps_timeout(poll_wfd):
    poll, wfd = poll_wfd
    poll.register(wfd, ovs.poller.POLLOUT)
    assert poll.poll(2 ** 40) == [(wfd, ovs.poller.POLLOUT)]


def test_poll_fd_above_fd_setsize(poll_wfd):
    poll, wfd = poll_wfd
    fd = 1100
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] <= fd:
        pytest.skip("RLIMIT_NOFILE is too low")
    fd = fcntl.fcntl(wfd, fcntl.F_DUPFD, fd)
    try:
        poll.register(fd, ovs.poller.POLLOUT)
        assert poll.poll(0) == [(fd, ovs.poller.POLLOUT)]
    finally:
        os.close(fd)
