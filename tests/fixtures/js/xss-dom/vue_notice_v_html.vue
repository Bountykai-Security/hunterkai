<template>
  <div class="notice">
    <h2>Notice</h2>
    <div v-html="message"></div>
  </div>
</template>

<script setup>
import { computed } from "vue";
import { useRoute } from "vue-router";

const route = useRoute();
const message = computed(() => route.query.msg ?? "");
</script>
