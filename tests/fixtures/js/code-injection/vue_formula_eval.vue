<template>
  <section class="calculator">
    <p>Result: {{ result }}</p>
  </section>
</template>

<script setup>
import { computed } from "vue";
import { useRoute } from "vue-router";

const route = useRoute();
const result = computed(() => new Function(`return (${route.query.formula || "0"});`)());
</script>
