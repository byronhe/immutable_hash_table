------------------------------ MODULE CuckooSpec ------------------------------
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Keys, Buckets, Cap, Tags, MaxItems, MaxKicks, MaxSeeds

Slots == 1..(Cardinality(Buckets) * Cap)
BucketOf(sl) == ((sl - 1) \div Cap) + 1
BucketSlots(b) == {sl \in Slots : BucketOf(sl) = b}

VARIABLES
    items,          \* Sequence of keys 0..MaxItems
    keyHash,        \* Function [Keys -> 0..2] abstracting hash diversity & collisions
    seed,           \* Current seed attempt 1..MaxSeeds
    phase,          \* "InsertStep" | "KickLoop" | "Done" | "DuplicateKey" | "Failed"
    idx,            \* Current index in 1..(Len(items) + 1)
    tags,           \* [Slots -> ({0} \cup Tags)] (0 = empty)
    slot_key,       \* [Slots -> (Keys \cup {"NONE"})]
    cur_key,        \* Evicted floating key during KickLoop (or "NONE")
    cur_b,          \* Current bucket during KickLoop (0 when inactive)
    kick_step       \* Current kickout depth 0..MaxKicks

vars == <<items, keyHash, seed, phase, idx, tags, slot_key, cur_key, cur_b, kick_step>>

Range(seq) == {seq[i] : i \in 1..Len(seq)}
HasDuplicates(seq) == \E i, j \in 1..Len(seq) : i /= j /\ seq[i] = seq[j]
KeyVal(k) == k

NumB == Cardinality(Buckets)
B1(k, s) == ((keyHash[k] + s - 1) % NumB) + 1
B2(k, s) ==
    LET b1 == B1(k, s)
        step == ((keyHash[k] + s) % (NumB - 1)) + 1
    IN ((b1 - 1 + step) % NumB) + 1
TagOf(k, s) == ((keyHash[k] + 2 * s) % Cardinality(Tags)) + 1

DupInBucket(b, k, s) ==
    \E sl \in BucketSlots(b) : tags[sl] = TagOf(k, s) /\ slot_key[sl] = k

FindCuckoo(q) ==
    LET b1 == B1(q, seed)
        b2 == B2(q, seed)
        t == TagOf(q, seed)
    IN IF \E sl \in BucketSlots(b1) : tags[sl] = t /\ slot_key[sl] = q THEN KeyVal(q)
       ELSE IF \E sl \in BucketSlots(b2) : tags[sl] = t /\ slot_key[sl] = q THEN KeyVal(q)
       ELSE "NONE"

OccupiedKeys == {slot_key[sl] : sl \in {sl2 \in Slots : tags[sl2] /= 0}}

InitSequences ==
    UNION {[1..n -> Keys] : n \in 0..MaxItems}

Init ==
    /\ items \in InitSequences
    /\ keyHash \in [Keys -> 0..2]
    /\ seed = 1
    /\ phase = IF Len(items) = 0 THEN "Done" ELSE "InsertStep"
    /\ idx = 1
    /\ tags = [sl \in Slots |-> 0]
    /\ slot_key = [sl \in Slots |-> "NONE"]
    /\ cur_key = "NONE"
    /\ cur_b = 0
    /\ kick_step = 0

InsertStep ==
    /\ phase = "InsertStep"
    /\ IF idx > Len(items)
       THEN /\ phase' = "Done"
            /\ UNCHANGED <<items, keyHash, seed, idx, tags, slot_key, cur_key, cur_b, kick_step>>
       ELSE LET k == items[idx]
                b1 == B1(k, seed)
                b2 == B2(k, seed)
                t == TagOf(k, seed)
            IN IF DupInBucket(b1, k, seed) \/ DupInBucket(b2, k, seed)
               THEN /\ phase' = "DuplicateKey"
                    /\ UNCHANGED <<items, keyHash, seed, idx, tags, slot_key, cur_key, cur_b, kick_step>>
               ELSE IF \E sl \in BucketSlots(b1) : tags[sl] = 0
               THEN LET sl == CHOOSE s2 \in BucketSlots(b1) : tags[s2] = 0
                    IN /\ tags' = [tags EXCEPT ![sl] = t]
                       /\ slot_key' = [slot_key EXCEPT ![sl] = k]
                       /\ idx' = idx + 1
                       /\ UNCHANGED <<items, keyHash, seed, phase, cur_key, cur_b, kick_step>>
               ELSE IF \E sl \in BucketSlots(b2) : tags[sl] = 0
               THEN LET sl == CHOOSE s2 \in BucketSlots(b2) : tags[s2] = 0
                    IN /\ tags' = [tags EXCEPT ![sl] = t]
                       /\ slot_key' = [slot_key EXCEPT ![sl] = k]
                       /\ idx' = idx + 1
                       /\ UNCHANGED <<items, keyHash, seed, phase, cur_key, cur_b, kick_step>>
               ELSE \E startB \in {b1, b2} :
                       /\ phase' = "KickLoop"
                       /\ cur_key' = k
                       /\ cur_b' = startB
                       /\ kick_step' = 0
                       /\ UNCHANGED <<items, keyHash, seed, idx, tags, slot_key>>

KickStep ==
    /\ phase = "KickLoop"
    /\ IF kick_step < MaxKicks
       THEN \E sl \in BucketSlots(cur_b) :
                LET kicked == slot_key[sl]
                    nextB == IF cur_b = B1(kicked, seed) THEN B2(kicked, seed) ELSE B1(kicked, seed)
                    newTags == [tags EXCEPT ![sl] = TagOf(cur_key, seed)]
                    newKeys == [slot_key EXCEPT ![sl] = cur_key]
                IN IF \E freeSl \in BucketSlots(nextB) : newTags[freeSl] = 0
                   THEN LET targetSl == CHOOSE s2 \in BucketSlots(nextB) : newTags[s2] = 0
                        IN /\ tags' = [newTags EXCEPT ![targetSl] = TagOf(kicked, seed)]
                           /\ slot_key' = [newKeys EXCEPT ![targetSl] = kicked]
                           /\ phase' = "InsertStep"
                           /\ idx' = idx + 1
                           /\ cur_key' = "NONE"
                           /\ cur_b' = 0
                           /\ kick_step' = 0
                           /\ UNCHANGED <<items, keyHash, seed>>
                   ELSE /\ tags' = newTags
                        /\ slot_key' = newKeys
                        /\ cur_key' = kicked
                        /\ cur_b' = nextB
                        /\ kick_step' = kick_step + 1
                        /\ UNCHANGED <<items, keyHash, seed, phase, idx>>
       ELSE IF seed < MaxSeeds
            THEN /\ seed' = seed + 1
                 /\ idx' = 1
                 /\ tags' = [sl \in Slots |-> 0]
                 /\ slot_key' = [sl \in Slots |-> "NONE"]
                 /\ cur_key' = "NONE"
                 /\ cur_b' = 0
                 /\ kick_step' = 0
                 /\ phase' = "InsertStep"
                 /\ UNCHANGED <<items, keyHash>>
            ELSE /\ phase' = "Failed"
                 /\ cur_key' = "NONE"
                 /\ cur_b' = 0
                 /\ UNCHANGED <<items, keyHash, seed, idx, tags, slot_key, kick_step>>

Terminated ==
    /\ phase \in {"Done", "DuplicateKey", "Failed"}
    /\ UNCHANGED vars

Next ==
    \/ InsertStep
    \/ KickStep
    \/ Terminated

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* --- Invariants & Properties ---

TypeOK ==
    /\ seed \in 1..MaxSeeds
    /\ phase \in {"InsertStep", "KickLoop", "Done", "DuplicateKey", "Failed"}
    /\ idx \in 1..(Len(items) + 1)
    /\ tags \in [Slots -> ({0} \cup Tags)]
    /\ slot_key \in [Slots -> (Keys \cup {"NONE"})]
    /\ cur_key \in (Keys \cup {"NONE"})
    /\ cur_b \in ({0} \cup Buckets)
    /\ kick_step \in 0..MaxKicks

DistinctBuckets ==
    \A k \in Keys, s \in 1..MaxSeeds : B1(k, s) /= B2(k, s)

TagSlotConsistency ==
    \A sl \in Slots :
        /\ (tags[sl] = 0 <=> slot_key[sl] = "NONE")
        /\ (tags[sl] /= 0 =>
                /\ tags[sl] = TagOf(slot_key[sl], seed)
                /\ BucketOf(sl) \in {B1(slot_key[sl], seed), B2(slot_key[sl], seed)})

KeyConservation ==
    /\ (phase = "InsertStep" /\ idx >= 1) =>
            OccupiedKeys = {items[j] : j \in 1..(idx - 1)}
    /\ (phase = "KickLoop") =>
            /\ cur_key /= "NONE"
            /\ cur_key \notin OccupiedKeys
            /\ (OccupiedKeys \cup {cur_key}) = {items[j] : j \in 1..idx}
    /\ (phase = "Done") =>
            /\ OccupiedKeys = Range(items)
            /\ ~HasDuplicates(items)

DuplicateDetection ==
    (phase = "DuplicateKey") => HasDuplicates(items)

LookupCorrectness ==
    (phase = "Done") =>
        /\ (\A k \in Range(items) : FindCuckoo(k) = KeyVal(k))
        /\ (\A k \in (Keys \ Range(items)) : FindCuckoo(k) = "NONE")

EventuallyTerminates ==
    <>(phase \in {"Done", "DuplicateKey", "Failed"})

=============================================================================
