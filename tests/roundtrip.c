// SPDX-License-Identifier: AGPL-3.0-only
#include "pqomemo.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static pq_bytes field(const pq_result *r, size_t i)
{
    assert(r);
    return pq_field(r, i);
}
static pq_identity identity(const pq_result *r, size_t i)
{
    return (pq_identity){field(r,i), field(r,i+1)};
}
static pq_key public_key(const pq_result *r, uint32_t id)
{
    return (pq_key){id, field(r,1), field(r,2)};
}
static void exchange(int one_time)
{
    pq_address alice = {{(const uint8_t *)"alice@example.org",17}, 1001, 11};
    pq_address bob = {{(const uint8_t *)"bob@example.org",15}, 2002, 22};
    pq_result *a = pq_generate_identity(), *b = pq_generate_identity();
    pq_context tx = {alice, bob, field(a,0), identity(b,2), {0}};
    pq_context rx = {bob, alice, field(b,0), identity(a,2), {0}};
    pq_result *ec = pq_generate_key(rx.local_ec_secret, PQ_EC, 1);
    pq_result *spk = pq_generate_key(rx.local_ec_secret, PQ_SIGNED_EC, 2);
    pq_result *kem = pq_generate_key(rx.local_ec_secret, PQ_MLKEM, 3);
    pq_result *ot = pq_generate_key(rx.local_ec_secret, PQ_MLKEM, 4);
    pq_key extra = public_key(ot,4), pk = public_key(ec,1);
    pq_manifest m = {public_key(spk,2), public_key(kem,3), &extra, one_time};
    pq_result *sig = pq_sign_bundle(identity(b,0), m);
    pq_manifest changed = m;
    changed.spk.id++;
    assert(!pq_start(tx,changed,field(sig,0),field(sig,1),pk));
    assert(!pq_start(tx,m,field(sig,0),(pq_bytes){0},pk));
    pq_result *start = pq_start(tx,m,field(sig,0),field(sig,1),pk);
    tx.session = field(start,0);
    const uint8_t data[32] = {1,0,3,4};
    pq_bytes mk = {data,sizeof data};
    pq_result *sent = pq_encrypt(tx,mk);
    assert(field(sent,2).data[0] == 3);
    tx.session = field(sent,0);
    pq_entry entry = {bob, field(sent,1)};
    pq_result *header = pq_sign_header(identity(a,0),alice,&entry,1);
    pq_auth auth = {&entry,1,field(header,0),field(header,1)};
    pq_records keys = {field(ec,0),field(spk,0),field(one_time ? ot : kem,0)};
    pq_auth bad = auth;
    bad.ec_sig.len = 0;
    assert(!pq_decrypt(rx,3,entry.message,bad,keys));
    bad = auth;
    bad.pq_sig.len = 0;
    assert(!pq_decrypt(rx,3,entry.message,bad,keys));
    pq_result *received = pq_decrypt(rx,3,entry.message,auth,keys);
    assert(field(received,1).len == 32 && !memcmp(field(received,1).data,data,32));
    assert(field(received,2).len == 33);
    rx.session = field(received,0);
    assert(!pq_decrypt(rx,3,entry.message,auth,keys));
    pq_result *reply = pq_encrypt(rx,mk);
    assert(field(reply,2).data[0] == 2);
    pq_result *plain = pq_decrypt(tx,2,field(reply,1),(pq_auth){0},(pq_records){0});
    assert(field(plain,1).len == 32 && !memcmp(field(plain,1).data,data,32));
    pq_result *all[] = {a,b,ec,spk,kem,ot,sig,start,sent,header,received,reply,plain};
    for (size_t i=0; i<sizeof all/sizeof *all; ++i) pq_free(all[i]);
}
int main(void)
{
    assert(pq_abi_version() == 1);
    pq_free(NULL);
    assert(!pq_generate_key((pq_bytes){NULL,32},PQ_MLKEM,0));
    exchange(1);
    exchange(0);
    puts("Hybrid bundle, authenticated PQXDH, replay rejection and ratchet reply OK");
    return 0;
}
