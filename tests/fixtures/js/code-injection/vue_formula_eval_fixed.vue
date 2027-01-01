<template>
  <section class="calculator">
    <p>Result: {{ result }}</p>
  </section>
</template>

<script setup>
import { computed } from "vue";
import { useRoute } from "vue-router";

const route = useRoute();
const result = computed(() => String(route.query.formula || "0").split("+").reduce((sum, part) => sum + Number(part), 0));
</script>
