"""Tests for task queue behavior."""

from core.task_queue import TaskQueue, TaskStatus


def test_dependent_task_ready_only_after_success():
    queue = TaskQueue()
    parent = queue.add_task("parent", "example.com", "test", "none", metadata={"handler": "test"})
    child = queue.add_task("child", "example.com", "test", "none", prerequisites=(parent.task_id,), metadata={"handler": "test"})

    assert queue.get_next_ready().task_id == parent.task_id
    queue.start_task(parent.task_id)
    queue.complete_task(parent.task_id, result={"ok": True})

    assert queue.get_next_ready().task_id == child.task_id


def test_failed_prerequisite_blocks_dependants_but_not_independent_task():
    queue = TaskQueue()
    parent = queue.add_task("parent", "example.com", "test", "none")
    child = queue.add_task("child", "example.com", "test", "none", prerequisites=(parent.task_id,), deduplication_key="child")
    independent = queue.add_task("independent", "other.example.com", "test", "none")

    queue.start_task(parent.task_id)
    queue.fail_task(parent.task_id, "expected failure")
    queue.block_dependants()

    assert child.status == TaskStatus.SKIPPED
    assert queue.get_next_ready().task_id == independent.task_id


def test_manual_checkpoint_not_reexecuted():
    queue = TaskQueue()
    task = queue.add_task("manual", "example.com", "test", "none")
    queue.start_task(task.task_id)
    queue.require_user_input(task.task_id, "Validate manually")

    assert task.status == TaskStatus.NEEDS_USER_INPUT
    assert queue.get_next_ready() is None


def test_unique_ids_and_deduplication():
    queue = TaskQueue()
    first = queue.add_task("first", "example.com", "test", "none", deduplication_key="same")
    duplicate = queue.add_task("duplicate", "example.com", "test", "none", deduplication_key="same")
    assert first.task_id == duplicate.task_id
