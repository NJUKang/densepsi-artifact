#pragma once

#include "defines.h"
#include "hashing.h"
#include <algorithm>
#include <array>
#include <iostream>
#include <limits>
#include <numeric>
#include <queue>
#include <span>
#include <stdexcept>
#include <unordered_map>

#define MAX_ATTEMPTION 500
#define DUMMY 0xffffffffu

struct additional_data {
    uint64_t fingerprint;
    uint32_t index;
};

struct cuckoo_hash_entry {
    uint32_t value;
    additional_data data;
};

bool cuckoo_insert_element(const hash_state &hs, const psi_element_t &element,
                           const additional_data &data,
                           std::vector<cuckoo_hash_entry> &table) {
    psi_element_t curr_element = element;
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
cuckoo_hash(const hash_state &hs, const std::span<psi_element_t> &elements,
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

#if PSI_MODE_SPARSE

// Exact augmenting-path b-matching for two-choice items. Each item is oriented
// to one endpoint, and each endpoint has `capacity` slots. Unlike bounded
// random-walk Cuckoo insertion, this reports failure iff no such orientation
// exists for the supplied graph.
inline std::vector<size_t> orient_two_choice_items(
    std::span<const std::array<uint32_t, 2>> endpoints, size_t bucket_count,
    size_t capacity) {
    if (bucket_count == 0 || capacity == 0)
        throw std::invalid_argument(
            "query routing needs nonzero bucket count and capacity");

    const size_t unassigned = std::numeric_limits<size_t>::max();
    std::vector<size_t> assignment(endpoints.size(), unassigned);
    std::vector<std::vector<size_t>> bucket_items(bucket_count);
    std::vector<uint32_t> seen_item(endpoints.size(), 0);
    std::vector<uint32_t> seen_bucket(bucket_count, 0);
    std::vector<size_t> parent_item_for_bucket(bucket_count, unassigned);
    uint32_t search_id = 0;

    for (size_t new_item = 0; new_item < endpoints.size(); ++new_item) {
        if (++search_id == 0) {
            std::fill(seen_item.begin(), seen_item.end(), 0);
            std::fill(seen_bucket.begin(), seen_bucket.end(), 0);
            search_id = 1;
        }

        std::queue<size_t> frontier;
        frontier.push(new_item);
        seen_item[new_item] = search_id;
        size_t free_bucket = unassigned;

        while (!frontier.empty() && free_bucket == unassigned) {
            const size_t item = frontier.front();
            frontier.pop();
            for (size_t choice = 0; choice < 2; ++choice) {
                const uint32_t bucket = endpoints[item][choice];
                if (bucket >= bucket_count)
                    throw std::invalid_argument(
                        "query-routing endpoint is out of range");
                if (seen_bucket[bucket] == search_id)
                    continue;
                seen_bucket[bucket] = search_id;
                parent_item_for_bucket[bucket] = item;

                if (bucket_items[bucket].size() < capacity) {
                    free_bucket = bucket;
                    break;
                }
                for (const size_t occupant : bucket_items[bucket]) {
                    if (seen_item[occupant] != search_id) {
                        seen_item[occupant] = search_id;
                        frontier.push(occupant);
                    }
                }
            }
        }

        if (free_bucket == unassigned)
            throw std::runtime_error(
                "exact sparse-query routing has no feasible orientation");

        // Walk the alternating path backwards. Moving an item into the free
        // bucket frees its old bucket for the preceding item on the path.
        size_t bucket = free_bucket;
        while (true) {
            const size_t item = parent_item_for_bucket[bucket];
            const size_t old_bucket = assignment[item];
            if (old_bucket != unassigned) {
                auto &old_items = bucket_items[old_bucket];
                const auto position =
                    std::find(old_items.begin(), old_items.end(), item);
                if (position == old_items.end())
                    throw std::logic_error(
                        "query-routing assignment invariant violated");
                old_items.erase(position);
            }
            bucket_items[bucket].push_back(item);
            assignment[item] = bucket;
            if (old_bucket == unassigned)
                break;
            bucket = old_bucket;
        }
    }
    return assignment;
}

struct sparse_query_routing {
    std::vector<std::vector<cuckoo_hash_entry>> execution_tables;
    std::vector<size_t> execution_loads;
    size_t candidate_count;
    size_t max_compressed_multiplicity;
    size_t max_bucket_load;
};

inline sparse_query_routing route_sparse_query_candidates(
    const hash_state &hs, std::span<const query_t> candidates,
    size_t executions) {
    if (hs.nhashfuns != 2)
        throw std::invalid_argument(
            "joint sparse-query routing currently requires k=2");
    if (executions == 0)
        throw std::invalid_argument("sparse-query executions must be nonzero");

    std::unordered_map<uint32_t, size_t> multiplicities;
    size_t max_multiplicity = 0;
    for (const query_t &candidate : candidates)
        max_multiplicity =
            std::max(max_multiplicity, ++multiplicities[candidate.hash]);
    if (max_multiplicity > hs.nhashfuns * executions) {
        throw std::runtime_error(
            "compressed query multiplicity exceeds k * executions");
    }

    std::vector<std::array<uint32_t, 2>> endpoints(candidates.size());
    std::vector<uint32_t> values(candidates.size());
    for (size_t item = 0; item < candidates.size(); ++item) {
        for (uint32_t k = 0; k < 2; ++k)
            hash(hs, candidates[item].hash, endpoints[item][k], values[item], k);
        if (endpoints[item][0] == endpoints[item][1])
            throw std::logic_error(
                "downstream k=2 hashes produced the same bucket");
    }

    const std::vector<size_t> assignment =
        orient_two_choice_items(endpoints, hs.nbins, executions);
    std::vector<std::vector<size_t>> bucket_items(hs.nbins);
    for (size_t item = 0; item < assignment.size(); ++item)
        bucket_items[assignment[item]].push_back(item);

    const cuckoo_hash_entry empty_entry{
        DUMMY, (additional_data){.fingerprint = 0, .index = DUMMY}};
    std::vector<std::vector<cuckoo_hash_entry>> tables(
        executions, std::vector<cuckoo_hash_entry>(hs.nbins, empty_entry));
    std::vector<size_t> execution_loads(executions, 0);
    std::vector<size_t> execution_order(executions);
    size_t max_bucket_load = 0;

    for (size_t bucket = 0; bucket < bucket_items.size(); ++bucket) {
        const auto &items = bucket_items[bucket];
        max_bucket_load = std::max(max_bucket_load, items.size());
        std::iota(execution_order.begin(), execution_order.end(), 0);
        std::stable_sort(execution_order.begin(), execution_order.end(),
                         [&execution_loads](size_t left, size_t right) {
                             return execution_loads[left] <
                                    execution_loads[right];
                         });
        for (size_t slot = 0; slot < items.size(); ++slot) {
            const size_t execution = execution_order[slot];
            const size_t item = items[slot];
            const query_t &candidate = candidates[item];
            tables[execution][bucket] = {
                values[item],
                (additional_data){.fingerprint = candidate.fingerprint,
                                  .index = candidate.index}};
            ++execution_loads[execution];
        }
    }

    return {
        .execution_tables = std::move(tables),
        .execution_loads = std::move(execution_loads),
        .candidate_count = candidates.size(),
        .max_compressed_multiplicity = max_multiplicity,
        .max_bucket_load = max_bucket_load,
    };
}

#endif
