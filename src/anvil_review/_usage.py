from __future__ import annotations

import json
import math

from .models import StageTelemetry


def record(value):
    return value if isinstance(value, dict) else {}


def clean(value):
    return value.strip() if isinstance(value, str) else ''


def object_text(text):
    text = text.strip()
    if text.startswith('{'):
        try:
            return json.loads(text)
        except ValueError:
            pass


def events(text, lines=False):
    single = None if lines else object_text(text)
    if single is not None:
        return [single]
    # A Unicode line separator can be part of a JSON string in an LF-framed stream.
    records = text.splitlines() if lines else text.split('\n')
    return [item for line in records if (item := object_text(line)) is not None]


def first(*values):
    return next((value for value in values if value is not None), None)


def total(values):
    present = [value for value in values if value is not None]
    if present:
        return sum(present)


def number(data, *names, decimal=False):
    for name in names:
        value = data.get(name)
        if type(value) in (int, float) and value >= 0:
            if decimal:
                try:
                    if math.isfinite(value):
                        return float(value)
                except OverflowError:
                    pass
            elif type(value) is int or value.is_integer():
                return int(value)


def tokens(data, pi=False):
    if pi and data.keys() & {'input','cacheRead','cacheWrite','output'}:
        cached = number(data,'cacheRead')
        return total([number(data,'input'), cached, number(data,'cacheWrite')]), cached, number(data,'output')
    created = ('cache_creation_input_tokens','cacheCreationInputTokens')
    read = ('cache_read_input_tokens','cacheReadInputTokens')
    inputs = number(data, 'input_tokens','inputTokens')
    outputs = number(data, 'output_tokens','outputTokens')
    if data.keys() & set(created + read):
        cached = number(data,*read)
        return total([inputs,cached,number(data,*created)]), cached, outputs
    cached = first(number(data,'cached_input_tokens','cachedInputTokens','cache_read_tokens','cacheReadTokens'),
                   number(record(data.get('input_tokens_details')), 'cached_tokens'))
    inputs = first(inputs, number(data,'prompt_tokens'))
    return (max(inputs,cached or 0) if inputs is not None else None, cached,
            first(outputs, number(data,'completion_tokens')))


def price(data):
    amount = first(number(data,'total_cost_usd','cost_usd','costUSD','totalCostUsd',decimal=True),
                   number(record(data.get('cost')), 'total','total_usd','usd',decimal=True))
    if amount is not None:
        return round(amount,6)


def latency(data):
    seconds = number(data,'ttft_s',decimal=True)
    if seconds is None:
        ms = number(data,'ttft_ms','ttft_stream_ms',decimal=True)
        if ms is None:
            return
        seconds = ms/1000
    return round(seconds,3)


def primary(data):
    def rank(pair):
        name, details = pair
        usage = record(details)
        return -sum(int(usage[k]) for k in ('inputTokens','outputTokens') if type(usage.get(k)) in (int,float)), name.strip()
    return min((rank(pair) for pair in record(data.get('modelUsage')).items() if clean(pair[0])),default=(0,''))[1]


def assign(stats, counts, amount):
    stats.input_tokens, stats.cached_input_tokens, stats.output_tokens = counts
    if amount is not None:
        stats.cost_source, stats.cost_usd = 'reported', round(amount,6)


def envelope(stats, items, claude=False):
    counts = [None]*3
    amount = None
    for data in items:
        usage = record(data.get('usage'))
        models = [record(entry) for entry in record(data.get('modelUsage')).values()]
        stats.ttft_s = first(stats.ttft_s, latency(data))
        stats.turn_count = first(stats.turn_count, number(data,'num_turns'), None if claude else number(data,'turns'))
        if claude:
            calls = record(usage.get('server_tool_use'))
            stats.tool_call_count = total(number(calls,k) for k in calls)
        amount = first(amount,price(data),total(map(price,models)) if claude else price(usage))
        counts = list(map(first, counts, tokens(usage)))
        if models and None in counts:
            aggregate = list(map(total,zip(*map(tokens,models))))
            if counts[1] is None and None not in aggregate[:2]:
                counts[0] = aggregate[0]
            counts = list(map(first, counts, aggregate))
    if counts[0] is not None:
        counts[0] = max(counts[0], counts[1] or 0)
    assign(stats, counts, amount)


def agy_stats(stats, stream):
    durations, results = {}, []
    calls = fallback = 0
    seen = False
    for event in stream:
        kind = event.get('event') or event.get('type')
        seen |= kind in ('init','session','step_update','tool_use','tool_call','message','result','error')
        calls += kind in ('tool_use','tool_call')
        if event.get('event') == 'step_update':
            step = record(event.get('step_update'))
            calls += step.get('step_type') in ('command','tool_call','tool_use','read_file','grep','search','find')
            elapsed = number(step,'duration_seconds',decimal=True)
            if step.get('state') == 'DONE' and elapsed is not None:
                index = step.get('step_index')
                if type(index) is not int:
                    fallback -= 1
                    index = fallback
                durations[index] = elapsed
        if event.get('event') == 'result':
            results = [record(event.get('result')),event]
        elif event.get('type') == 'result':
            results = [event]
    if seen:
        stats.tool_call_count = calls
    if durations:
        stats.model_duration_s = round(sum(durations.values()),3)
    envelope(stats, (part for data in results for part in (data,record(data.get('stats')))))


CODEX_EVENTS = 'thread.started turn.started turn.completed turn.failed item.started item.updated item.completed error'.split()
_PI_EVENTS = ('session agent_start agent_end agent_settled turn_start turn_end message_start message_update '
              'message_end tool_execution_start tool_execution_end').split()


def reason(message):
    signals = [message.get(key) for key in ('rawStopReason','finish_reason','stopReason')]
    for status in ('length','max_tokens','max_output_tokens','error','aborted','pending','deferred','toolUse','tool_calls','stop'):
        if status in signals:
            return {'max_tokens':'length','max_output_tokens':'length','tool_calls':'toolUse'}.get(status,status)
    if any(signals):
        return 'unknown'


def stream_stats(stats, stream, pi):
    types = _PI_EVENTS if pi else CODEX_EVENTS
    if not any(event.get('type') in types for event in stream):
        return
    calls = turns = 0
    rows, costs = [], []
    answer = None
    for event in stream:
        kind = event.get('type')
        if pi:
            if kind == 'agent_settled' and event.get('aborted') is True:
                stats.stop_reason = 'aborted'
            calls += kind == 'tool_execution_start'
            if kind == 'turn_start':
                turns += 1
                stats.stop_reason = stats.last_output_tokens = stats.last_reasoning_tokens = answer = None
            message = record(event.get('message'))
            if kind != 'message_end' or message.get('role') != 'assistant':
                continue
            answer = message
            stats.stop_reason = reason(message)
            usage = record(message.get('usage'))
            stats.last_reasoning_tokens = first(number(usage,'reasoning'), *(
                number(record(usage.get(key)), 'reasoning_tokens')
                for key in ('completion_tokens_details','output_tokens_details')))
            counts = tokens(usage,True)
            stats.last_output_tokens = counts[2]
            costs.append(price(usage))
        else:
            if stats.ttft_s is None:
                stats.ttft_s = latency(event)
            if kind == 'item.completed':
                calls += record(event.get('item')).get('type') in (
                    'mcp_tool_call','file_change','web_search','tool_call','command_execution')
            if kind != 'turn.completed':
                continue
            turns += 1
            usage = record(event.get('usage'))
            counts = tokens(usage)
            costs.append(first(price(event),price(usage)))
        rows.append(counts)
    stats.tool_call_count, stats.turn_count = calls, turns or None
    assign(stats, map(total,zip(*rows)) if rows else [None]*3, total(costs))
    return answer


def telemetry(name, raw, prompt_chars, output_chars, enabled):
    stats = StageTelemetry(prompt_chars,output_chars)
    if enabled:
        if name == 'claude':
            data = object_text(raw) or {}
            if data.get('type') == 'result' or 'structured_output' in data:
                envelope(stats,[data],True)
        elif name == 'agy':
            agy_stats(stats, events(raw))
        elif name in ('codex','pi'):
            stream_stats(stats,events(raw),name == 'pi')
    return stats
