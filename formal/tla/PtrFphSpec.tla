------------------------------ MODULE PtrFphSpec ------------------------------
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Keys, Buckets, Slots, Pilots, Tags, MaxItems, MaxEvicts, MaxSeeds

VARIABLES
    items,          \* Sequence of logical keys to build (length 0..MaxItems)
    keyHash,        \* Function [Keys -> 0..3] abstracting per-key hash diversity & collisions
    seed,           \* Current seed attempt 1..MaxSeeds
    phase,          \* "CheckDup" | "PilotLoop" | "Done" | "DuplicateKey" | "Failed"
    pilots,         \* Function [Buckets -> Pilots]
    owner,          \* Function [Slots -> 0..Cardinality(Buckets)] (0 means empty -1)
    in_queue,       \* Function [Buckets -> BOOLEAN]
    evict_count,    \* 0..MaxEvicts
    epoch,          \* Monotonic counter for eviction scoring
    meta,           \* Final slot tag array [Slots -> ({0} \cup Tags)]
    slot_key        \* Final slot key array [Slots -> (Keys \cup {"NONE"})]

vars == <<items, keyHash, seed, phase, pilots, owner, in_queue, evict_count, epoch, meta, slot_key>>

Range(seq) == {seq[i] : i \in 1..Len(seq)}
HasDuplicates(seq) == \E i, j \in 1..Len(seq) : i /= j /\ seq[i] = seq[j]

KeyVal(k) == k

BucketOf(k, s) == ((keyHash[k] + s) % Cardinality(Buckets)) + 1
TagOf(k, s) == ((keyHash[k] + 2 * s) % Cardinality(Tags)) + 1
SlotOf(k, p, s) == ((keyHash[k] + (p * p) + s) % Cardinality(Slots)) + 1

BucketItems(b, s) == {i \in 1..Len(items) : BucketOf(items[i], s) = b}
BucketCount(b, s) == Cardinality(BucketItems(b, s))

PlacedSlotsFor(b, p, s) == {SlotOf(items[i], p, s) : i \in BucketItems(b, s)}

\* Deterministic priority choice matching PtrFphBuilder's max-size PQ (tie-break smallest bucket id).
NextQueueBucket ==
    CHOOSE b \in Buckets :
        in_queue[b] /\ \A o \in Buckets : in_queue[o] =>
            (BucketCount(b, seed) > BucketCount(o, seed) \/
             (BucketCount(b, seed) = BucketCount(o, seed) /\ b <= o))

SelfCollides(b, p) ==
    \E i, j \in BucketItems(b, seed) :
        i /= j /\ SlotOf(items[i], p, seed) = SlotOf(items[j], p, seed)

ConflictingBuckets(b, p) ==
    {owner[sl] : sl \in {sl2 \in PlacedSlotsFor(b, p, seed) : owner[sl2] /= 0}}

IsFreePilot(b, p) == ~SelfCollides(b, p) /\ ConflictingBuckets(b, p) = {}
ValidPilot(b, p) == ~SelfCollides(b, p)

EmptyTable ==
    /\ meta' = [s \in Slots |-> 0]
    /\ slot_key' = [s \in Slots |-> "NONE"]

FinalMeta ==
    [sl \in Slots |->
        IF \E i \in 1..Len(items) : SlotOf(items[i], pilots[BucketOf(items[i], seed)], seed) = sl
        THEN LET i == CHOOSE idx \in 1..Len(items) :
                          SlotOf(items[idx], pilots[BucketOf(items[idx], seed)], seed) = sl
             IN TagOf(items[i], seed)
        ELSE 0]

FinalSlotKey ==
    [sl \in Slots |->
        IF \E i \in 1..Len(items) : SlotOf(items[i], pilots[BucketOf(items[i], seed)], seed) = sl
        THEN LET i == CHOOSE idx \in 1..Len(items) :
                          SlotOf(items[idx], pilots[BucketOf(items[idx], seed)], seed) = sl
             IN items[i]
        ELSE "NONE"]

FindPtrFph(q) ==
    LET b == BucketOf(q, seed)
        p == pilots[b]
        sl == SlotOf(q, p, seed)
    IN IF meta[sl] = TagOf(q, seed) /\ slot_key[sl] = q THEN KeyVal(q) ELSE "NONE"

InitSequences ==
    UNION {[1..n -> Keys] : n \in 0..MaxItems}

Init ==
    /\ items \in InitSequences
    /\ keyHash \in [Keys -> 0..3]
    /\ seed = 1
    /\ phase = IF Len(items) = 0 THEN "Done" ELSE "CheckDup"
    /\ pilots = [b \in Buckets |-> 1]
    /\ owner = [sl \in Slots |-> 0]
    /\ in_queue = [b \in Buckets |-> (Len(items) > 0 /\ BucketCount(b, 1) > 0)]
    /\ evict_count = 0
    /\ epoch = 1
    /\ meta = [sl \in Slots |-> 0]
    /\ slot_key = [sl \in Slots |-> "NONE"]

CheckDup ==
    /\ phase = "CheckDup"
    /\ IF \E b \in Buckets : \E i, j \in BucketItems(b, seed) :
            i /= j /\ items[i] = items[j]
       THEN /\ phase' = "DuplicateKey"
            /\ UNCHANGED <<items, keyHash, seed, pilots, owner, in_queue, evict_count, epoch, meta, slot_key>>
       ELSE /\ phase' = "PilotLoop"
            /\ UNCHANGED <<items, keyHash, seed, pilots, owner, in_queue, evict_count, epoch, meta, slot_key>>

PlaceFreePilot ==
    /\ phase = "PilotLoop"
    /\ \E b \in Buckets : in_queue[b]
    /\ LET b == NextQueueBucket
       IN \E p \in Pilots :
            /\ IsFreePilot(b, p)
            /\ pilots' = [pilots EXCEPT ![b] = p]
            /\ owner' = [sl \in Slots |-> IF sl \in PlacedSlotsFor(b, p, seed) THEN b ELSE owner[sl]]
            /\ in_queue' = [in_queue EXCEPT ![b] = FALSE]
            /\ epoch' = epoch + 1
            /\ UNCHANGED <<items, keyHash, seed, phase, evict_count, meta, slot_key>>

PlaceEvictingPilot ==
    /\ phase = "PilotLoop"
    /\ \E b \in Buckets : in_queue[b]
    /\ LET b == NextQueueBucket
       IN /\ ~\E fp \in Pilots : IsFreePilot(b, fp)
          /\ \E p \in Pilots :
                /\ ValidPilot(b, p)
                /\ evict_count + Cardinality(ConflictingBuckets(b, p)) <= MaxEvicts
                /\ LET conf == ConflictingBuckets(b, p)
                   IN /\ pilots' = [pilots EXCEPT ![b] = p]
                      /\ evict_count' = evict_count + Cardinality(conf)
                      /\ owner' = [sl \in Slots |->
                                    IF sl \in PlacedSlotsFor(b, p, seed) THEN b
                                    ELSE IF owner[sl] \in conf THEN 0
                                    ELSE owner[sl]]
                      /\ in_queue' = [bk \in Buckets |->
                                        IF bk = b THEN FALSE
                                        ELSE IF bk \in conf THEN TRUE
                                        ELSE in_queue[bk]]
                      /\ epoch' = epoch + 1
                      /\ UNCHANGED <<items, keyHash, seed, phase, meta, slot_key>>

RetryOrFail ==
    /\ phase = "PilotLoop"
    /\ \E b \in Buckets : in_queue[b]
    /\ LET b == NextQueueBucket
       IN /\ ~\E fp \in Pilots : IsFreePilot(b, fp)
          /\ ~\E vp \in Pilots :
                ValidPilot(b, vp) /\ evict_count + Cardinality(ConflictingBuckets(b, vp)) <= MaxEvicts
          /\ IF seed < MaxSeeds
             THEN /\ seed' = seed + 1
                  /\ pilots' = [bk \in Buckets |-> 1]
                  /\ owner' = [sl \in Slots |-> 0]
                  /\ in_queue' = [bk \in Buckets |-> BucketCount(bk, seed + 1) > 0]
                  /\ evict_count' = 0
                  /\ epoch' = 1
                  /\ phase' = "CheckDup"
                  /\ UNCHANGED <<items, keyHash, meta, slot_key>>
             ELSE /\ phase' = "Failed"
                  /\ UNCHANGED <<items, keyHash, seed, pilots, owner, in_queue, evict_count, epoch, meta, slot_key>>

FinalizeBuild ==
    /\ phase = "PilotLoop"
    /\ ~\E b \in Buckets : in_queue[b]
    /\ phase' = "Done"
    /\ meta' = FinalMeta
    /\ slot_key' = FinalSlotKey
    /\ UNCHANGED <<items, keyHash, seed, pilots, owner, in_queue, evict_count, epoch>>

Terminated ==
    /\ phase \in {"Done", "DuplicateKey", "Failed"}
    /\ UNCHANGED vars

Next ==
    \/ CheckDup
    \/ PlaceFreePilot
    \/ PlaceEvictingPilot
    \/ RetryOrFail
    \/ FinalizeBuild
    \/ Terminated

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* --- Invariants & Properties ---

TypeOK ==
    /\ seed \in 1..MaxSeeds
    /\ phase \in {"CheckDup", "PilotLoop", "Done", "DuplicateKey", "Failed"}
    /\ pilots \in [Buckets -> Pilots]
    /\ owner \in [Slots -> (0..Cardinality(Buckets))]
    /\ in_queue \in [Buckets -> BOOLEAN]
    /\ evict_count \in 0..MaxEvicts
    /\ meta \in [Slots -> ({0} \cup Tags)]
    /\ slot_key \in [Slots -> (Keys \cup {"NONE"})]

OwnerConsistency ==
    \A sl \in Slots :
        owner[sl] /= 0 =>
            /\ ~in_queue[owner[sl]]
            /\ sl \in PlacedSlotsFor(owner[sl], pilots[owner[sl]], seed)

NoSlotCollision ==
    \A b1, b2 \in Buckets :
        (b1 /= b2 /\ BucketCount(b1, seed) > 0 /\ BucketCount(b2, seed) > 0 /\ ~in_queue[b1] /\ ~in_queue[b2]) =>
            (PlacedSlotsFor(b1, pilots[b1], seed) \cap PlacedSlotsFor(b2, pilots[b2], seed) = {})

BucketCoverage ==
    (phase = "Done" /\ Len(items) > 0) =>
        \A b \in Buckets :
            BucketCount(b, seed) > 0 =>
                (/\ ~in_queue[b]
                 /\ \A i \in BucketItems(b, seed) :
                        owner[SlotOf(items[i], pilots[b], seed)] = b)

DuplicateDetection ==
    (phase = "DuplicateKey") => HasDuplicates(items)

NoDuplicateSuccess ==
    (phase = "Done") => ~HasDuplicates(items)

LookupCorrectness ==
    (phase = "Done") =>
        /\ (\A k \in Range(items) : FindPtrFph(k) = KeyVal(k))
        /\ (\A k \in (Keys \ Range(items)) : FindPtrFph(k) = "NONE")

EventuallyTerminates ==
    <>(phase \in {"Done", "DuplicateKey", "Failed"})

=============================================================================
