#include <vmlinux.h>
#include <vmlinux_missing.h>

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct {
  __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
  __uint(max_entries, 1);
  __type(key, u32);
  __type(value, u32);
} tail_call_map SEC(".maps");

struct generic_param {
  u64 correlation_id;
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, u32);
  __type(value, struct generic_param);
} generic_params SEC(".maps");

struct correlation_context {
  __be32 addr;
  u16 port;
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 1000);
  __type(key, u64);
  __type(value, struct correlation_context);
} context_map SEC(".maps");

SEC("kprobe/security_socket_connect")
int BPF_KPROBE(security_socket_connect, struct socket *sock,
               struct sockaddr *addr, int addrlen) {
  if (!sock || !addr) {
    return 0;
  }

  u32 type = BPF_CORE_READ(sock, type);
  // I only care about TCP for now.
  if (type != SOCK_STREAM) {
    return 0;
  }

  sa_family_t family = BPF_CORE_READ(addr, sa_family);
  if (family != AF_INET) {
    return 0;
  }

  struct sockaddr_in *in_sock = (struct sockaddr_in *)addr;
  __be16 port = BPF_CORE_READ(in_sock, sin_port);

  struct correlation_context correlation_ctx = {
      .addr = BPF_CORE_READ(in_sock, sin_addr.s_addr),
      .port = bpf_ntohs(port),
  };

  struct generic_param param = {
      .correlation_id = (u64)bpf_get_prandom_u32(),
  };
  u32 zero = 0;

  if (bpf_map_update_elem(&generic_params, &zero, &param, BPF_ANY) < 0) {
    return 0;
  }

  if (bpf_map_update_elem(&context_map, &param.correlation_id, &correlation_ctx,
                          BPF_ANY) < 0) {
    return 0;
  }

  bpf_tail_call_static(ctx, &tail_call_map, 0);

  return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
