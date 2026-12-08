#pragma once

#include "defines.h"
#include "hashing.h"
#include <iostream>
#include <span>

#define MAX_ATTEMPTION 500
#define DUMMY 0xffffffffu

struct additional_data {
    uint32_t fingerprint;
    uint32_t index;
};

struct cuckoo_hash_entry {
    uint32_t value;
    additional_data data;
};

bool cuckoo_insert_element(const hash_state &hs, const uint64_t &element,
                           const additional_data &data,
                           std::vector<cuckoo_hash_entry> &table) {
    uint64_t curr_element = element;
    additional_data curr_data = data;
    uint32_t nhashfun = 0;
    uint32_t address, value;

    for (size_t i = 0; i < MAX_ATTEMPTION; ++i) {
        hash(hs, curr_element, address, value, nhashfun);

        if (table[address].value == DUMMY) {
            table[address].value = value;
            table[address].data = curr_data;
            return true;
        }

        // collision, evict
        cuckoo_hash_entry evicted = table[address];
        table[address] = {value, curr_data};

        // update current to be the evicted element
        curr_element = hash_inverse(hs, address, evicted.value);
        curr_data = evicted.data;

        // rotate hash function
        nhashfun = (nhashfun + 1) % hs.nhashfuns;
    }

    // failed to insert
    return false;
}

std::vector<cuckoo_hash_entry>
cuckoo_hash(const hash_state &hs, const std::span<uint64_t> &elements,
            const std::span<additional_data> &datas = {}) {
    uint32_t address, value;
    std::vector<cuckoo_hash_entry> table(
        hs.nbins, (cuckoo_hash_entry){DUMMY, (additional_data){DUMMY, DUMMY}});

    for (size_t i = 0; i < elements.size(); ++i) {
        if (!cuckoo_insert_element(
                hs, elements[i],
                datas.empty() ? (additional_data){0} : datas[i], table)) {
            std::cerr << "failed to insert element" << std::endl;
            std::abort();
        }
    }

    return table;
}
